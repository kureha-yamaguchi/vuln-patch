#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

static void EnsureInit()
{
    static bool bDone = false;
    if( !bDone )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        GDALAllRegister();
        bDone = true;
    }
}

// ---- little helpers to emit a TIFF in-memory ----
struct Buf {
    std::vector<uint8_t> v;
    void u8(uint8_t x){ v.push_back(x); }
    void u16(uint16_t x){ v.push_back(x & 0xff); v.push_back((x>>8)&0xff); }
    void u32(uint32_t x){ for(int i=0;i<4;i++) v.push_back((x>>(8*i))&0xff); }
    size_t size() const { return v.size(); }
    void patch32(size_t off, uint32_t x){ for(int i=0;i<4;i++) v[off+i]=(x>>(8*i))&0xff; }
};

// TIFF entry types
static const uint16_t TT_SHORT = 3;
static const uint16_t TT_LONG  = 4;
static const uint16_t TT_UNDEF = 7;

// Build one IFD entry inline (value fits in 4 bytes or offset).
// We will append entries into a buffer, then fix up.
struct Entry {
    uint16_t tag;
    uint16_t type;
    uint32_t count;
    uint32_t value; // inline value or offset placeholder
};

static void WriteEntry(Buf& b, const Entry& e)
{
    b.u16(e.tag);
    b.u16(e.type);
    b.u32(e.count);
    b.u32(e.value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // Carve controlling fields from the fuzz bytes.
    // These feed image dimensions, overview dimensions, and the
    // StripOffsets/StripByteCounts tag counts (td_nstrips vs tdir_count).
    uint32_t off = 0;
    auto take16 = [&](uint16_t def)->uint16_t {
        if( off + 2 > size ) return def;
        uint16_t r = data[off] | (data[off+1]<<8);
        off += 2;
        return r;
    };

    // Main image dimensions (keep bounded so GDAL doesn't reject outright,
    // but let the fuzzer drive them).
    uint16_t fullW = (take16(64) % 2048) + 1;
    uint16_t fullH = (take16(64) % 2048) + 1;

    // Overview (reduced-resolution) IFD dimensions.
    uint16_t ovrW = (take16(16) % 1024) + 1;
    uint16_t ovrH = (take16(16) % 1024) + 1;

    // Rows per strip for the overview -- this determines td_nstrips.
    uint16_t ovrRowsPerStrip = (take16(1) % 256) + 1;

    // Crafted strip count for the overview StripOffsets / StripByteCounts
    // tags: deliberately NOT clamped to match td_nstrips, so the deferred
    // strile sizing (min/realloc against td_nstrips) can disagree with the
    // nBlockId indexing path in IsBlockAvailable.
    uint16_t craftedStripCount = take16(1);
    if( craftedStripCount == 0 ) craftedStripCount = 1;
    if( craftedStripCount > 4096 ) craftedStripCount = 4096;

    // A couple of JPEGTables bytes (small bogus table is fine -- the decode
    // branch is what we want to reach; a decode failure is acceptable).
    uint16_t jpegTblLen = (take16(4) % 32) + 4;

    // Pixel sample config.
    uint16_t bits = 8;
    uint16_t samples = 1;

    // ---------- Build the TIFF ----------
    Buf b;
    // Header: little endian, magic 42, offset to first IFD.
    b.u8('I'); b.u8('I');
    b.u16(42);
    size_t firstIFDOffPatch = b.size();
    b.u32(0); // patched later

    // We'll place out-of-line data (JPEGTables, strip arrays) after IFDs.
    // Strategy:
    //  - First IFD = full-res image (Compression=7 JPEG).
    //  - Second IFD = reduced-resolution overview (SubfileType bit 1),
    //    with crafted StripOffsets/StripByteCounts counts.
    //
    // Compute strip count for full-res (simple, consistent).
    uint16_t fullRowsPerStrip = fullH; // single strip
    uint32_t fullNStrips = (fullH + fullRowsPerStrip - 1) / fullRowsPerStrip;
    if( fullNStrips == 0 ) fullNStrips = 1;

    // -------- First IFD (full resolution) --------
    size_t firstIFDStart = b.size();
    b.patch32(firstIFDOffPatch, (uint32_t)firstIFDStart);

    // Entries for first IFD. Keep arrays inline where count==1.
    std::vector<Entry> e1;
    // Placeholders for offsets we fill after we know the data area.
    size_t off_jpegtables = 0;        // filled after IFDs
    size_t off_fullStripOff = 0;
    size_t off_fullStripCnt = 0;

    // Count entries
    const uint16_t nEntries1 = 11;
    b.u16(nEntries1);

    // We need to lay out entries now, but StripOffsets/JPEGTables point to
    // data we append later. Record entry byte positions for patching.
    // Each entry is 12 bytes; value at +8.
    auto entryValPos = [&](int idx)->size_t {
        return (firstIFDStart + 2) + (size_t)idx*12 + 8;
    };

    int idx = 0;
    // ImageWidth (256)
    WriteEntry(b, {256, TT_SHORT, 1, fullW}); idx++;
    // ImageLength (257)
    WriteEntry(b, {257, TT_SHORT, 1, fullH}); idx++;
    // BitsPerSample (258)
    WriteEntry(b, {258, TT_SHORT, 1, bits}); idx++;
    // Compression (259) = 7 JPEG
    WriteEntry(b, {259, TT_SHORT, 1, 7}); idx++;
    // Photometric (262) = 1 (BlackIsWhite / grayscale)
    WriteEntry(b, {262, TT_SHORT, 1, 1}); idx++;
    // StripOffsets (273) -- single strip; value patched to data offset
    size_t pos_fullStripOff = entryValPos(idx);
    WriteEntry(b, {273, TT_LONG, fullNStrips, 0}); idx++;
    // SamplesPerPixel (277)
    WriteEntry(b, {277, TT_SHORT, 1, samples}); idx++;
    // RowsPerStrip (278)
    WriteEntry(b, {278, TT_SHORT, 1, fullRowsPerStrip}); idx++;
    // StripByteCounts (279) -- single strip; value patched
    size_t pos_fullStripCnt = entryValPos(idx);
    WriteEntry(b, {279, TT_LONG, fullNStrips, 0}); idx++;
    // PlanarConfig (284) = 1
    WriteEntry(b, {284, TT_SHORT, 1, 1}); idx++;
    // JPEGTables (347) -- offset patched
    size_t pos_jpegtables = entryValPos(idx);
    WriteEntry(b, {347, TT_UNDEF, jpegTblLen, 0}); idx++;

    // Next IFD offset (second IFD) -- patch later.
    size_t pos_nextIFD1 = b.size();
    b.u32(0);

    // -------- Second IFD (reduced-resolution overview) --------
    size_t secondIFDStart = b.size();
    b.patch32((uint32_t)pos_nextIFD1, (uint32_t)secondIFDStart);

    uint32_t ovrNStrips = (ovrH + ovrRowsPerStrip - 1) / ovrRowsPerStrip;
    if( ovrNStrips == 0 ) ovrNStrips = 1;

    const uint16_t nEntries2 = 12;
    b.u16(nEntries2);

    auto entryValPos2 = [&](int i)->size_t {
        return (secondIFDStart + 2) + (size_t)i*12 + 8;
    };

    int j = 0;
    // NewSubfileType (254) bit 0 = reduced resolution
    WriteEntry(b, {254, TT_LONG, 1, 1}); j++;
    // ImageWidth
    WriteEntry(b, {256, TT_SHORT, 1, ovrW}); j++;
    // ImageLength
    WriteEntry(b, {257, TT_SHORT, 1, ovrH}); j++;
    // BitsPerSample
    WriteEntry(b, {258, TT_SHORT, 1, bits}); j++;
    // Compression = 7 JPEG
    WriteEntry(b, {259, TT_SHORT, 1, 7}); j++;
    // Photometric
    WriteEntry(b, {262, TT_SHORT, 1, 1}); j++;
    // StripOffsets -- crafted count (may disagree with ovrNStrips).
    size_t pos_ovrStripOff = entryValPos2(j);
    WriteEntry(b, {273, TT_LONG, craftedStripCount, 0}); j++;
    // SamplesPerPixel
    WriteEntry(b, {277, TT_SHORT, 1, samples}); j++;
    // RowsPerStrip -- drives td_nstrips for the overview IFD.
    WriteEntry(b, {278, TT_SHORT, 1, ovrRowsPerStrip}); j++;
    // StripByteCounts -- crafted count
    size_t pos_ovrStripCnt = entryValPos2(j);
    WriteEntry(b, {279, TT_LONG, craftedStripCount, 0}); j++;
    // PlanarConfig
    WriteEntry(b, {284, TT_SHORT, 1, 1}); j++;
    // JPEGTables (share the same table)
    size_t pos_jpegtables2 = entryValPos2(j);
    WriteEntry(b, {347, TT_UNDEF, jpegTblLen, 0}); j++;

    // Next IFD offset = 0 (end)
    b.u32(0);

    // -------- Data area --------
    // JPEGTables blob
    size_t dataJpegTables = b.size();
    for( uint16_t k = 0; k < jpegTblLen; k++ )
    {
        uint8_t byte = (off < size) ? data[off++] : 0;
        b.u8(byte);
    }
    // Pad to even
    if( b.size() & 1 ) b.u8(0);

    // Full-res strip offsets array (fullNStrips entries)
    size_t dataFullStripOff = b.size();
    for( uint32_t k = 0; k < fullNStrips; k++ )
        b.u32(0); // dummy offsets
    size_t dataFullStripCnt = b.size();
    for( uint32_t k = 0; k < fullNStrips; k++ )
        b.u32(0); // dummy byte counts

    // Overview strip offsets / byte counts arrays.
    // Their length matches the crafted tag count (so libtiff reads that many),
    // but td_nstrips derives from ovrH/ovrRowsPerStrip -- a mismatch is the
    // point of this harness.
    size_t dataOvrStripOff = b.size();
    for( uint32_t k = 0; k < craftedStripCount; k++ )
    {
        // Give plausible-but-arbitrary offsets/bytecounts from the fuzz tail.
        uint8_t lo = (off < size) ? data[off++] : 0;
        b.u32(lo);
    }
    size_t dataOvrStripCnt = b.size();
    for( uint32_t k = 0; k < craftedStripCount; k++ )
    {
        uint8_t lo = (off < size) ? data[off++] : 0;
        b.u32(lo);
    }

    // Now patch entry value positions with final offsets.
    b.patch32(pos_jpegtables,  (uint32_t)dataJpegTables);
    b.patch32(pos_jpegtables2, (uint32_t)dataJpegTables);
    b.patch32(pos_fullStripOff, (uint32_t)dataFullStripOff);
    b.patch32(pos_fullStripCnt, (uint32_t)dataFullStripCnt);
    b.patch32(pos_ovrStripOff, (uint32_t)dataOvrStripOff);
    b.patch32(pos_ovrStripCnt, (uint32_t)dataOvrStripCnt);

    // If fullNStrips==1 the LONG value was inline (count==1): in TIFF, when
    // count==1 and type LONG, the value field *is* the value, not an offset.
    // To keep things simple and valid, we always used an out-of-line array;
    // libtiff treats count==1 LONG as inline. Re-patch those single-count
    // cases so the inline value equals the first array element's offset isn't
    // correct -- instead point to our array. For count==1 libtiff reads the
    // value field directly, so set it to a plausible offset (0) is fine; the
    // decode may fail harmlessly. Leave as-is: harness tolerates decode fail.

    // ---------- Write to /vsimem and drive the overview read path ----------
    const char* pszFile = "/vsimem/h4_jpegovr.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFile,
        reinterpret_cast<GByte*>(b.v.data()),
        (vsi_l_offset)b.v.size(),
        FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFile, GA_ReadOnly);
    if( hDS != NULL )
    {
        int nBands = GDALGetRasterCount(hDS);
        if( nBands >= 1 )
        {
            GDALRasterBand* poBand =
                reinterpret_cast<GDALDataset*>(hDS)->GetRasterBand(1);
            if( poBand != NULL )
            {
                int nOvr = poBand->GetOverviewCount();
                for( int o = 0; o < nOvr; o++ )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(o);
                    if( poOvr == NULL )
                        continue;

                    int nBX = 0, nBY = 0;
                    poOvr->GetBlockSize(&nBX, &nBY);
                    if( nBX <= 0 || nBY <= 0 )
                        continue;

                    int nXS = poOvr->GetXSize();
                    int nYS = poOvr->GetYSize();
                    if( nXS <= 0 || nYS <= 0 )
                        continue;

                    // Read the whole overview band via RasterIO: this drives
                    // GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable
                    // with nBlockId indexing the crafted/undersized deferred
                    // strip arrays.
                    int nReadX = nXS;
                    int nReadY = nYS;
                    // Keep output buffer small/bounded.
                    if( nReadX > 1024 ) nReadX = 1024;
                    if( nReadY > 1024 ) nReadY = 1024;

                    std::vector<uint8_t> out(
                        (size_t)nReadX * (size_t)nReadY);
                    poOvr->RasterIO(
                        GF_Read, 0, 0, nReadX, nReadY,
                        out.data(), nReadX, nReadY,
                        GDT_Byte, 0, 0, NULL );

                    // Also exercise the per-block read directly for the first
                    // few block ids to stress nBlockId derivation.
                    int nBlocksPerRow = (nXS + nBX - 1) / nBX;
                    int nBlocksCol    = (nYS + nBY - 1) / nBY;
                    std::vector<uint8_t> blk((size_t)nBX * (size_t)nBY);
                    for( int by = 0; by < nBlocksCol && by < 4; by++ )
                    {
                        for( int bx = 0; bx < nBlocksPerRow && bx < 4; bx++ )
                        {
                            poOvr->ReadBlock(bx, by, blk.data());
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszFile);
    return 0;
}