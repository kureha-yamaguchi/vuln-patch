#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Enable deferred strile loading path explicitly (it is the default
        // for internal libtiff builds, but be explicit).
        GDALAllRegister();
        bInit = true;
    }
}

// Little-endian helpers appending to a growable byte buffer.
struct Buf {
    uint8_t* p;
    size_t   len;
    size_t   cap;
    Buf() : p(nullptr), len(0), cap(0) {}
    ~Buf() { free(p); }
    void reserve(size_t n) {
        if( n <= cap ) return;
        size_t nc = cap ? cap*2 : 256;
        while( nc < n ) nc *= 2;
        p = static_cast<uint8_t*>(realloc(p, nc));
        cap = nc;
    }
    void u8(uint8_t v) { reserve(len+1); p[len++] = v; }
    void u16(uint16_t v) { u8(v & 0xff); u8((v>>8)&0xff); }
    void u32(uint32_t v) { u16(v & 0xffff); u16((v>>16)&0xffff); }
    void raw(const void* d, size_t n) { reserve(len+n); memcpy(p+len, d, n); len += n; }
    void pad_to(size_t n) { while( len < n ) u8(0); }
};

// A TIFF directory entry: tag, type, count, value/offset
static void entry(Buf& b, uint16_t tag, uint16_t type, uint32_t count, uint32_t valoff)
{
    b.u16(tag);
    b.u16(type);
    b.u32(count);
    b.u32(valoff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 24 )
        return 0;

    // --- Carve controlling fields from the fuzz input ---
    // These are deliberately NOT clamped to "safe" values: we want the fuzzer
    // to drive td_nstrips / strip-tag counts / overview dims into ranges that
    // violate the IsBlockAvailable array-sizing assumption.
    size_t off = 0;
    uint16_t width      = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    uint16_t height     = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    uint16_t rowsPerStr = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    // Overview dimensions.
    uint16_t ovrWidth   = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    uint16_t ovrHeight  = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    uint16_t ovrRows    = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    // Number of strip-offset / strip-bytecount entries in the overview IFD.
    // This is the key field: the fuzzer gets the full range so it can make the
    // tag count disagree with the real strip count.
    uint16_t nStripOff  = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    uint16_t nStripCnt  = (uint16_t)(data[off] | (data[off+1]<<8)); off += 2;
    // Element type selector for the strip arrays (SHORT/LONG/LONG8).
    uint8_t  typeSel    = data[off++];
    uint8_t  flags      = data[off++];
    (void)flags;

    // Keep the actually-written strip tables small/bounded so we build a file
    // quickly; the *declared* counts (nStripOff/nStripCnt) can still exceed
    // what we write, which is exactly the under-sized-array scenario.
    uint32_t nWriteOff = (nStripOff % 8) + 1;
    uint32_t nWriteCnt = (nStripCnt % 8) + 1;

    // Pick strip array element type.
    uint16_t stripType;
    uint32_t stripTypeSize;
    switch( typeSel % 3 )
    {
        case 0: stripType = 3 /*SHORT*/; stripTypeSize = 2; break;
        case 1: stripType = 4 /*LONG*/;  stripTypeSize = 4; break;
        default: stripType = 16 /*LONG8*/; stripTypeSize = 8; break;
    }

    const uint8_t* payload = data + off;
    size_t payloadLen = size - off;

    // --- Build a two-IFD JPEG-compressed TIFF ---
    // IFD0: full-resolution image (SubfileType=0)
    // IFD1: reduced-resolution overview (SubfileType=1) -> GTiffJPEGOverviewBand
    Buf b;
    b.u16(0x4949);  // "II" little-endian
    b.u16(42);      // TIFF magic
    b.u32(8);       // offset of first IFD

    // We'll compute offsets by first laying out a plan. To keep it simple we
    // build sequentially, remembering fixup positions.

    // ---- IFD0 ----
    const int N0 = 10; // number of entries in IFD0
    size_t ifd0_pos = b.len; // == 8
    // Reserve the IFD0 block: 2 (count) + N0*12 + 4 (next ifd)
    size_t ifd0_size = 2 + N0*12 + 4;
    // External data (strip tables, jpegtables) will go after IFD1.
    // For IFD0 we put a single-strip pointing into a small JPEG stub region.

    // We will write IFD0, then IFD1, then the data pool.
    size_t ifd1_pos = ifd0_pos + ifd0_size;
    const int N1 = 11; // entries in IFD1
    size_t ifd1_size = 2 + N1*12 + 4;
    size_t pool_pos = ifd1_pos + ifd1_size;

    // Lay out data pool contents.
    // 1) JPEGTables stub (shared conceptually) - a tiny blob
    static const uint8_t jpegTablesStub[] = { 0xFF, 0xD8, 0xFF, 0xD9 };
    size_t jpegTables_pos = pool_pos;
    size_t jpegTables_len = sizeof(jpegTablesStub);

    // 2) IFD0 strip offset/bytecount (single LONG each)
    size_t ifd0_stripoff_pos = jpegTables_pos + jpegTables_len;
    // IFD0 single strip: 1 LONG offset + 1 LONG bytecount (inline would fit,
    // but keep external for uniformity)
    size_t ifd0_stripoff_val = ifd0_stripoff_pos;      // 4 bytes
    size_t ifd0_stripcnt_val = ifd0_stripoff_val + 4;  // 4 bytes

    // 3) IFD1 (overview) strip offset array - nWriteOff entries of stripType
    size_t ifd1_stripoff_pos = ifd0_stripcnt_val + 4;
    size_t ifd1_stripoff_len = (size_t)nWriteOff * stripTypeSize;
    // 4) IFD1 strip bytecount array
    size_t ifd1_stripcnt_pos = ifd1_stripoff_pos + ifd1_stripoff_len;
    size_t ifd1_stripcnt_len = (size_t)nWriteCnt * stripTypeSize;

    // 5) actual pixel/JPEG data region
    size_t imgdata_pos = ifd1_stripcnt_pos + ifd1_stripcnt_len;

    // ---- Now emit IFD0 ----
    b.pad_to(ifd0_pos);
    b.u16(N0);
    entry(b, 256, 3, 1, width ? width : 1);          // ImageWidth
    entry(b, 257, 3, 1, height ? height : 1);         // ImageLength
    entry(b, 258, 3, 1, 8);                            // BitsPerSample
    entry(b, 259, 3, 1, 7);                            // Compression = JPEG
    entry(b, 262, 3, 1, 1);                            // Photometric = minisblack
    entry(b, 273, 4, 1, (uint32_t)imgdata_pos);       // StripOffsets
    entry(b, 277, 3, 1, 1);                            // SamplesPerPixel
    entry(b, 278, 3, 1, rowsPerStr ? rowsPerStr : 1); // RowsPerStrip
    entry(b, 279, 4, 1, 4);                            // StripByteCounts (len=stub)
    entry(b, 347, 7, (uint32_t)jpegTables_len, (uint32_t)jpegTables_pos); // JPEGTables
    b.u32((uint32_t)ifd1_pos);                         // next IFD = overview

    // ---- Emit IFD1 (reduced-resolution overview) ----
    b.pad_to(ifd1_pos);
    b.u16(N1);
    entry(b, 254, 4, 1, 1);                            // SubfileType = reduced res
    entry(b, 256, 3, 1, ovrWidth ? ovrWidth : 1);     // ImageWidth
    entry(b, 257, 3, 1, ovrHeight ? ovrHeight : 1);    // ImageLength
    entry(b, 258, 3, 1, 8);                            // BitsPerSample
    entry(b, 259, 3, 1, 7);                            // Compression = JPEG
    entry(b, 262, 3, 1, 1);                            // Photometric
    // StripOffsets / StripByteCounts with DECLARED counts possibly larger than
    // the arrays we actually write — this is the sibling-bug driver.
    {
        uint32_t declOff = nStripOff ? nStripOff : 1;
        uint32_t declCnt = nStripCnt ? nStripCnt : 1;
        // If it would fit inline (count*size <= 4) libtiff stores inline;
        // force external by pointing at our written (possibly shorter) array.
        entry(b, 273, stripType, declOff, (uint32_t)ifd1_stripoff_pos); // StripOffsets
        entry(b, 277, 3, 1, 1);                        // SamplesPerPixel
        entry(b, 278, 3, 1, ovrRows ? ovrRows : 1);    // RowsPerStrip
        entry(b, 279, stripType, declCnt, (uint32_t)ifd1_stripcnt_pos); // StripByteCounts
    }
    entry(b, 347, 7, (uint32_t)jpegTables_len, (uint32_t)jpegTables_pos); // JPEGTables
    b.u32(0);                                          // no next IFD

    // ---- Emit data pool ----
    b.pad_to(jpegTables_pos);
    b.raw(jpegTablesStub, jpegTables_len);

    b.pad_to(ifd0_stripoff_val);
    b.u32((uint32_t)imgdata_pos);  // IFD0 strip offset
    b.u32(4);                      // IFD0 strip bytecount

    // IFD1 strip offset array (nWriteOff entries), values chosen within the file
    b.pad_to(ifd1_stripoff_pos);
    for( uint32_t i = 0; i < nWriteOff; ++i )
    {
        uint32_t v = (uint32_t)imgdata_pos;
        switch( stripTypeSize )
        {
            case 2: b.u16((uint16_t)(v & 0xffff)); break;
            case 4: b.u32(v); break;
            default: b.u32(v); b.u32(0); break;
        }
    }
    // IFD1 strip bytecount array (nWriteCnt entries)
    b.pad_to(ifd1_stripcnt_pos);
    for( uint32_t i = 0; i < nWriteCnt; ++i )
    {
        uint32_t v = 4;
        switch( stripTypeSize )
        {
            case 2: b.u16((uint16_t)(v & 0xffff)); break;
            case 4: b.u32(v); break;
            default: b.u32(v); b.u32(0); break;
        }
    }

    // Image/JPEG data region: splice fuzz payload here so the decode branch
    // sees attacker-controlled bytes.
    b.pad_to(imgdata_pos);
    if( payloadLen > 0 )
        b.raw(payload, payloadLen);
    // Ensure at least a minimal JPEG-looking blob.
    b.u8(0xFF); b.u8(0xD8); b.u8(0xFF); b.u8(0xD9);

    // --- Write to /vsimem and open ---
    const char* pszFile = "/vsimem/h4_jpegovr.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFile, b.p, (vsi_l_offset)b.len, FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFile, GA_ReadOnly);
    if( hDS != nullptr )
    {
        GDALDataset* poDS = static_cast<GDALDataset*>(hDS);
        int nBands = poDS->GetRasterCount();
        if( nBands >= 1 )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(1);
            if( poBand )
            {
                // Drive the overview decode path: GetOverview(i)->IReadBlock,
                // which routes through GTiffJPEGOverviewBand::IReadBlock ->
                // IsBlockAvailable with the deferred strip arrays.
                int nOvr = poBand->GetOverviewCount();
                for( int iO = 0; iO < nOvr && iO < 4; ++iO )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iO);
                    if( !poOvr )
                        continue;

                    int nBX = 0, nBY = 0;
                    poOvr->GetBlockSize(&nBX, &nBY);
                    if( nBX <= 0 || nBY <= 0 )
                        continue;

                    int nXBlocks = (poOvr->GetXSize() + nBX - 1) / nBX;
                    int nYBlocks = (poOvr->GetYSize() + nBY - 1) / nBY;

                    // Read several block ids including the far corner so
                    // nBlockId can exceed the under-sized strip array.
                    for( int by = 0; by < nYBlocks && by < 4; ++by )
                    {
                        for( int bx = 0; bx < nXBlocks && bx < 4; ++bx )
                        {
                            GDALRasterBlock* poBlk =
                                poOvr->GetLockedBlockRef(bx, by, TRUE);
                            if( poBlk )
                                poBlk->DropLock();
                        }
                    }

                    // Also probe data coverage status, which calls
                    // IGetDataCoverageStatus -> IsBlockAvailable directly.
                    int nStatus = poOvr->GetDataCoverageStatus(
                        0, 0, poOvr->GetXSize(), poOvr->GetYSize(),
                        0, nullptr);
                    (void)nStatus;
                }

                // Also exercise the top-level band so coverage of the main
                // deferred strip array path is touched.
                int nStatus0 = poBand->GetDataCoverageStatus(
                    0, 0, poBand->GetXSize(), poBand->GetYSize(),
                    0, nullptr);
                (void)nStatus0;
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszFile);

    return 0;
}