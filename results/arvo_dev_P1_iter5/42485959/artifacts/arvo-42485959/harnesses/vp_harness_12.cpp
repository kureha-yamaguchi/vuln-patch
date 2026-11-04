#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Allow deferred strile load path (the vulnerable region).
        GDALAllRegister();
        bInit = true;
    }
}

// ---- Little-endian TIFF writer helpers -------------------------------------
struct Buf {
    uint8_t* p;
    size_t len;
    size_t cap;
    Buf(): p(nullptr), len(0), cap(0) {}
    ~Buf(){ free(p); }
    void ensure(size_t n){
        if( len + n > cap ){
            size_t ncap = (cap? cap*2 : 1024);
            while( ncap < len+n ) ncap *= 2;
            p = (uint8_t*)realloc(p, ncap);
            cap = ncap;
        }
    }
    void u8(uint8_t v){ ensure(1); p[len++]=v; }
    void u16(uint16_t v){ ensure(2); p[len++]=v&0xff; p[len++]=(v>>8)&0xff; }
    void u32(uint32_t v){ ensure(4); for(int i=0;i<4;i++) p[len++]=(v>>(8*i))&0xff; }
    void raw(const void* d, size_t n){ ensure(n); memcpy(p+len,d,n); len+=n; }
    void patch32(size_t off, uint32_t v){ for(int i=0;i<4;i++) p[off+i]=(v>>(8*i))&0xff; }
};

// Build an IFD entry (12 bytes): tag, type, count, value/offset.
static void IFDEntry(Buf& b, uint16_t tag, uint16_t type, uint32_t count, uint32_t value)
{
    b.u16(tag);
    b.u16(type);
    b.u32(count);
    b.u32(value);
}

// TIFF types
static const uint16_t TT_SHORT = 3;
static const uint16_t TT_LONG  = 4;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // Carve controlling fields from the fuzz input. These are the fields that
    // drive the tdir_count-vs-actual-array mismatch the root cause depends on.
    size_t pos = 0;
    auto rd16 = [&](uint16_t def)->uint16_t {
        if( pos+2 > size ) return def;
        uint16_t v = data[pos] | (data[pos+1]<<8);
        pos += 2;
        return v;
    };
    auto rd32 = [&](uint32_t def)->uint32_t {
        if( pos+4 > size ) return def;
        uint32_t v = (uint32_t)data[pos] | ((uint32_t)data[pos+1]<<8) |
                     ((uint32_t)data[pos+2]<<16) | ((uint32_t)data[pos+3]<<24);
        pos += 4;
        return v;
    };

    // Main image geometry (keep small to run fast, but let fuzzer influence it)
    uint16_t width   = (rd16(256) & 0x1ff) + 16;   // 16..527
    uint16_t height  = (rd16(256) & 0x1ff) + 16;
    uint16_t tw      = ((rd16(16) & 0x0f) + 1) * 16;   // multiple of 16
    uint16_t th      = ((rd16(16) & 0x0f) + 1) * 16;

    // The declared tdir_count for TileOffsets/TileByteCounts (THE field that
    // violates IsBlockAvailable's assumption when it disagrees with the number
    // of values actually fetched). Let the fuzzer own it fully.
    uint32_t declaredTileCount = rd32(0);

    // Overview geometry.
    uint16_t ovrW = (width / 2) ? (width / 2) : 1;
    uint16_t ovrH = (height / 2) ? (height / 2) : 1;

    // Number of tile arrays we actually emit for main IFD.
    int tilesAcross = (width + tw - 1) / tw;
    int tilesDown   = (height + th - 1) / th;
    long nTilesMain = (long)tilesAcross * (long)tilesDown;
    if( nTilesMain < 1 ) nTilesMain = 1;
    if( nTilesMain > 4096 ) nTilesMain = 4096; // bound work

    // If fuzzer gave a huge/zero declared count, keep it; else use provided.
    // We intentionally do NOT clamp declaredTileCount to the real count: the
    // mismatch is the whole point.
    if( declaredTileCount == 0 )
        declaredTileCount = (uint32_t)(nTilesMain + 1);

    // A tiny fake JPEG table / payload so the band exists; the strile data is
    // not required to decode fully to reach IsBlockAvailable indexing.
    static const uint8_t jpegTables[] = {
        0xFF,0xD8, 0xFF,0xDB,0x00,0x43,0x00,
        0x08,0x06,0x06,0x07,0x06,0x05,0x08,0x07,0x07,0x07,0x09,0x09,0x08,
        0xFF,0xD9
    };

    Buf tif;

    // ---- TIFF header -------------------------------------------------------
    tif.u8('I'); tif.u8('I');
    tif.u16(42);
    size_t firstIFDOffPatch = tif.len;
    tif.u32(0); // offset of first IFD, patched later

    // We'll lay out: tile arrays, jpeg tables, then IFD0, then overview IFD.
    // Emit tile offset/bytecount arrays. We emit nTilesMain real entries but
    // the IFD will declare `declaredTileCount` -> mismatch.
    // libtiff fetches with a limit; GDAL's IsBlockAvailable trusts tdir_count.

    // Tile offsets array (LONG). Give them bogus-but-small offsets into the
    // JPEG tables region to avoid immediate rejection.
    size_t tileOffArrayPos = tif.len;
    uint32_t fakeDataOff = 0; // patched below after we know jpeg offset
    for( long i = 0; i < nTilesMain; i++ )
        tif.u32(0);

    size_t tileCntArrayPos = tif.len;
    for( long i = 0; i < nTilesMain; i++ )
        tif.u32((uint32_t)sizeof(jpegTables));

    // Overview tile arrays (single tile)
    size_t ovrTileOffPos = tif.len;
    tif.u32(0);
    size_t ovrTileCntPos = tif.len;
    tif.u32((uint32_t)sizeof(jpegTables));

    // BitsPerSample array (1 sample -> inline is fine, but keep simple)
    // JPEGTables blob
    size_t jpegTablesPos = tif.len;
    tif.raw(jpegTables, sizeof(jpegTables));

    // Point tile offsets at the jpeg tables blob.
    fakeDataOff = (uint32_t)jpegTablesPos;
    for( long i = 0; i < nTilesMain; i++ )
        tif.patch32(tileOffArrayPos + 4*i, fakeDataOff);
    tif.patch32(ovrTileOffPos, fakeDataOff);

    // Align to word boundary for IFD.
    while( tif.len & 1 ) tif.u8(0);

    // ---- IFD0 (main image) -------------------------------------------------
    size_t ifd0Pos = tif.len;
    tif.patch32(firstIFDOffPatch, (uint32_t)ifd0Pos);

    uint16_t nEntries0 = 13;
    tif.u16(nEntries0);

    IFDEntry(tif, 256, TT_LONG,  1, width);        // ImageWidth
    IFDEntry(tif, 257, TT_LONG,  1, height);       // ImageLength
    IFDEntry(tif, 258, TT_SHORT, 1, 8);            // BitsPerSample
    IFDEntry(tif, 259, TT_SHORT, 1, 7);            // Compression = JPEG
    IFDEntry(tif, 262, TT_SHORT, 1, 1);            // Photometric = BlackIsZero
    IFDEntry(tif, 277, TT_SHORT, 1, 1);            // SamplesPerPixel
    IFDEntry(tif, 284, TT_SHORT, 1, 1);            // PlanarConfig = contig
    IFDEntry(tif, 322, TT_LONG,  1, tw);           // TileWidth
    IFDEntry(tif, 323, TT_LONG,  1, th);           // TileLength
    // TileOffsets: declared count mismatched on purpose.
    IFDEntry(tif, 324, TT_LONG,  declaredTileCount, (uint32_t)tileOffArrayPos);
    // TileByteCounts: declared count mismatched on purpose.
    IFDEntry(tif, 325, TT_LONG,  declaredTileCount, (uint32_t)tileCntArrayPos);
    // JPEGTables
    IFDEntry(tif, 347, 7 /*UNDEFINED*/, (uint32_t)sizeof(jpegTables), (uint32_t)jpegTablesPos);
    // SubfileType -> mark this as reduced? no, this is main.
    IFDEntry(tif, 254, TT_LONG, 1, 0);             // NewSubfileType = 0

    // Next IFD offset -> overview IFD (patched later)
    size_t nextIFD0Patch = tif.len;
    tif.u32(0);

    while( tif.len & 1 ) tif.u8(0);

    // ---- Overview IFD (reduced resolution) ---------------------------------
    size_t ovrIFDPos = tif.len;
    tif.patch32(nextIFD0Patch, (uint32_t)ovrIFDPos);

    // tile dims for overview
    uint16_t otw = tw, oth = th;

    uint16_t nEntriesO = 13;
    tif.u16(nEntriesO);

    IFDEntry(tif, 256, TT_LONG,  1, ovrW);
    IFDEntry(tif, 257, TT_LONG,  1, ovrH);
    IFDEntry(tif, 258, TT_SHORT, 1, 8);
    IFDEntry(tif, 259, TT_SHORT, 1, 7);            // JPEG
    IFDEntry(tif, 262, TT_SHORT, 1, 1);
    IFDEntry(tif, 277, TT_SHORT, 1, 1);
    IFDEntry(tif, 284, TT_SHORT, 1, 1);
    IFDEntry(tif, 322, TT_LONG,  1, otw);
    IFDEntry(tif, 323, TT_LONG,  1, oth);
    // Overview tile offsets/bytecounts: also declare a mismatched count to
    // exercise the overview strile array path.
    {
        uint32_t ovrDeclared = (declaredTileCount >> 1) ? (declaredTileCount >> 1) : 2;
        IFDEntry(tif, 324, TT_LONG, ovrDeclared, (uint32_t)ovrTileOffPos);
        IFDEntry(tif, 325, TT_LONG, ovrDeclared, (uint32_t)ovrTileCntPos);
    }
    IFDEntry(tif, 347, 7, (uint32_t)sizeof(jpegTables), (uint32_t)jpegTablesPos);
    IFDEntry(tif, 254, TT_LONG, 1, 1);             // NewSubfileType = reduced res

    tif.u32(0); // next IFD = none

    // ---- Write to /vsimem and open ----------------------------------------
    const char* pszFile = "/vsimem/h4_jpeg_ovr.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(pszFile, tif.p, (vsi_l_offset)tif.len, FALSE);
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFile, GA_ReadOnly);
    if( hDS != nullptr )
    {
        int nBands = GDALGetRasterCount(hDS);
        for( int b = 1; b <= nBands && b <= 4; b++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if( hBand == nullptr )
                continue;

            // ---- NEW ROUTE: drive into the JPEG overview band's IReadBlock --
            int nOvr = GDALGetOverviewCount(hBand);
            for( int o = 0; o < nOvr && o < 4; o++ )
            {
                GDALRasterBandH hOvr = GDALGetOverview(hBand, o);
                if( hOvr == nullptr )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hOvr, &nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                int nXBlocks =
                    (GDALGetRasterBandXSize(hOvr) + nBXSize - 1) / nBXSize;
                int nYBlocks =
                    (GDALGetRasterBandYSize(hOvr) + nBYSize - 1) / nBYSize;
                if( nXBlocks < 1 ) nXBlocks = 1;
                if( nYBlocks < 1 ) nYBlocks = 1;

                // Read every block of the overview band -> GTiffJPEGOverviewBand
                // ::IReadBlock -> poGDS->IsBlockAvailable on mismatched strile
                // arrays. Also probe a couple of out-of-range block ids which
                // the fuzzer can mutate the geometry to grow.
                for( int by = 0; by < nYBlocks && by < 64; by++ )
                {
                    for( int bx = 0; bx < nXBlocks && bx < 64; bx++ )
                    {
                        GDALReadBlock(hOvr, bx, by, nullptr);
                    }
                }
            }

            // Also drive the main band's IReadBlock + coverage status so that
            // on the FIXED build we still exercise the region further.
            {
                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
                if( nBXSize > 0 && nBYSize > 0 )
                {
                    GDALReadBlock(hBand, 0, 0, nullptr);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszFile);

    return 0;
}