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

// H2: GTiffOddBitsBand::IReadBlock
//
// Route: build a GeoTIFF whose BitsPerSample is a non-standard/odd value (e.g.
// 12 bits), which makes GDAL instantiate GTiffOddBitsBand rather than the
// standard GTiffRasterBand. Reading a block on that band variant calls
// GTiffDataset::IsBlockAvailable(nBlockId) with a block id derived from the
// read coordinates. If the StripOffsets/StripByteCounts TIFF tags carry a
// tdir_count larger than the strip arrays actually allocated by the
// deferred-strile fill path, IsBlockAvailable indexes td_stripoffset[nBlockId]
// past the heap allocation -- the same unchecked array-index root cause as the
// PoC, reached through the odd-bits read path.
//
// We assemble a little-endian classic TIFF by hand so the fuzzer starts inside
// the right dialect, and splice fuzz bytes into the fields that matter:
// ImageWidth, ImageLength, RowsPerStrip, BitsPerSample, and the StripOffsets /
// StripByteCounts tag counts/types. We then GDALOpen it from /vsimem and read
// bands so the odd-bits IReadBlock path fires.

static void InitOnce()
{
    static bool done = false;
    if( !done )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_NUM_THREADS", "1");
        GDALAllRegister();
        done = true;
    }
}

// Helpers to append little-endian values to a growing buffer.
static void put16(std::vector_fake_t*, void*) {} // placeholder, unused

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    InitOnce();

    if( size < 16 )
        return 0;

    // --- Carve controlling fields from the fuzz input (full range given) ---
    size_t off = 0;
    auto take8  = [&](uint8_t def)->uint8_t  { return off < size ? data[off++] : def; };
    auto take16 = [&](uint16_t def)->uint16_t {
        uint16_t v = def;
        if( off + 1 < size ) { v = (uint16_t)(data[off] | (data[off+1] << 8)); off += 2; }
        return v;
    };
    auto take32 = [&](uint32_t def)->uint32_t {
        uint32_t v = def;
        if( off + 3 < size ) {
            v = (uint32_t)data[off] | ((uint32_t)data[off+1] << 8) |
                ((uint32_t)data[off+2] << 16) | ((uint32_t)data[off+3] << 24);
            off += 4;
        }
        return v;
    };

    const uint32_t nImageWidth  = take32(4);
    const uint32_t nImageLength = take32(4);
    const uint32_t nRowsPerStrip= take32(1);
    // BitsPerSample: odd/non-standard bit depth drives the GTiffOddBitsBand path.
    uint16_t nBitsPerSample     = take16(12);
    const uint16_t nStripOffTag_Type   = take16(3 /*SHORT*/);
    const uint16_t nStripOffTag_Count  = take16(1);
    const uint16_t nStripByteTag_Type  = take16(3 /*SHORT*/);
    const uint16_t nStripByteTag_Count = take16(1);
    const uint16_t nSamplesPerPixel    = (take8(1) % 3) + 1;

    // The remainder of the fuzz input becomes raw image/strip payload.
    const uint8_t *payload = data + off;
    size_t payloadLen = (off < size) ? (size - off) : 0;

    // --- Build the TIFF byte stream by hand (little-endian classic TIFF) ---
    std::vector<uint8_t> buf;
    auto emit8  = [&](uint8_t v){ buf.push_back(v); };
    auto emit16 = [&](uint16_t v){ buf.push_back(v & 0xff); buf.push_back((v >> 8) & 0xff); };
    auto emit32 = [&](uint32_t v){
        buf.push_back(v & 0xff); buf.push_back((v >> 8) & 0xff);
        buf.push_back((v >> 16) & 0xff); buf.push_back((v >> 24) & 0xff);
    };

    // Header: "II", 42, offset to first IFD.
    emit8('I'); emit8('I');
    emit16(42);
    const uint32_t ifdOffsetPos = (uint32_t)buf.size();
    emit32(0); // placeholder, patched later

    // We will lay out: [header][image data][IFD].
    // First, reserve space for image data right after header area. Put the
    // image data now so the IFD can reference its offset.
    const uint32_t imageDataOffset = (uint32_t)buf.size();
    {
        // Write up to some bounded amount of payload as "strip data".
        size_t n = payloadLen;
        if( n > 4096 ) n = 4096;
        if( n == 0 ) { buf.push_back(0); n = 1; }
        for( size_t i = 0; i < n; i++ )
            buf.push_back(payloadLen ? payload[i % payloadLen] : 0);
    }

    // Align IFD to even offset.
    if( buf.size() & 1 ) buf.push_back(0);
    const uint32_t ifdOffset = (uint32_t)buf.size();

    // Patch the first-IFD offset in the header.
    buf[ifdOffsetPos + 0] = ifdOffset & 0xff;
    buf[ifdOffsetPos + 1] = (ifdOffset >> 8) & 0xff;
    buf[ifdOffsetPos + 2] = (ifdOffset >> 16) & 0xff;
    buf[ifdOffsetPos + 3] = (ifdOffset >> 24) & 0xff;

    // TIFF tag emitters.
    auto emitTagShort = [&](uint16_t tag, uint16_t value){
        emit16(tag);
        emit16(3);        // TIFF_SHORT
        emit32(1);        // count
        emit16(value);    // value in-place
        emit16(0);        // pad to 4 bytes
    };
    auto emitTagLong = [&](uint16_t tag, uint32_t value){
        emit16(tag);
        emit16(4);        // TIFF_LONG
        emit32(1);        // count
        emit32(value);
    };
    // Raw tag with fuzzer-controlled type/count and an in-place value.
    auto emitTagRaw = [&](uint16_t tag, uint16_t type, uint32_t count, uint32_t value){
        emit16(tag);
        emit16(type);
        emit32(count);
        emit32(value);
    };

    // Number of directory entries.
    const uint16_t nEntries = 11;

    emit16(nEntries);

    // Required baseline tags.
    emitTagLong (256, nImageWidth);                 // ImageWidth
    emitTagLong (257, nImageLength);                // ImageLength
    emitTagShort(258, nBitsPerSample);              // BitsPerSample (odd bits here)
    emitTagShort(259, 1);                           // Compression = none
    emitTagShort(262, (nSamplesPerPixel >= 3) ? 2 : 1); // Photometric
    // StripOffsets: fuzzer-controlled type/count, value points at image data.
    emitTagRaw  (273, nStripOffTag_Type ? nStripOffTag_Type : 3,
                 nStripOffTag_Count ? nStripOffTag_Count : 1, imageDataOffset);
    emitTagShort(277, nSamplesPerPixel);            // SamplesPerPixel
    emitTagLong (278, nRowsPerStrip ? nRowsPerStrip : 1); // RowsPerStrip
    // StripByteCounts: fuzzer-controlled type/count.
    emitTagRaw  (279, nStripByteTag_Type ? nStripByteTag_Type : 3,
                 nStripByteTag_Count ? nStripByteTag_Count : 1, 1);
    emitTagShort(284, 1);                           // PlanarConfig = contig
    emitTagShort(339, 1);                           // SampleFormat = unsigned int

    // Next IFD offset = 0.
    emit32(0);

    // --- Hand the assembled file to GDAL via /vsimem ---
    const char *pszFilename = "/vsimem/h2_oddbits.tif";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename, reinterpret_cast<GByte*>(buf.data()),
        static_cast<vsi_l_offset>(buf.size()), FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open read-only so the DEFER_STRILE_LOAD / IsBlockAvailable path is active.
    GDALDatasetH hDS = GDALOpenEx(pszFilename, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);
    if( hDS != nullptr )
    {
        int nBands = GDALGetRasterCount(hDS);
        for( int b = 1; b <= nBands && b <= 4; ++b )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if( hBand == nullptr )
                continue;

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            int nXBlocks = (GDALGetRasterBandXSize(hBand) + nBXSize - 1) / nBXSize;
            int nYBlocks = (GDALGetRasterBandYSize(hBand) + nBYSize - 1) / nBYSize;

            // Bound iterations so we stay fast.
            if( nXBlocks < 0 ) nXBlocks = 0;
            if( nYBlocks < 0 ) nYBlocks = 0;
            if( nXBlocks > 64 ) nXBlocks = 64;
            if( nYBlocks > 64 ) nYBlocks = 64;

            // Allocate a block buffer sized for the band's native block.
            GDALDataType eDT = GDALGetRasterDataType(hBand);
            int nDTSize = GDALGetDataTypeSizeBytes(eDT);
            if( nDTSize <= 0 ) nDTSize = 1;
            size_t nBufSize = (size_t)nBXSize * (size_t)nBYSize * (size_t)nDTSize;
            if( nBufSize == 0 || nBufSize > (16u * 1024u * 1024u) )
                continue;
            void *pBuf = VSIMalloc(nBufSize);
            if( pBuf == nullptr )
                continue;

            // Drive the odd-bits IReadBlock path block by block. The first
            // out-of-array block id makes IsBlockAvailable index the short
            // deferred-strile arrays.
            for( int by = 0; by < nYBlocks; ++by )
            {
                for( int bx = 0; bx < nXBlocks; ++bx )
                {
                    GDALReadBlock(hBand, bx, by, pBuf);
                }
            }

            VSIFree(pBuf);

            // Also exercise the data-coverage status path on this band.
            double dfPct = 0.0;
            GDALGetDataCoverageStatus(hBand, 0, 0,
                                      GDALGetRasterBandXSize(hBand) > 0 ?
                                        GDALGetRasterBandXSize(hBand) : 1,
                                      GDALGetRasterBandYSize(hBand) > 0 ?
                                        GDALGetRasterBandYSize(hBand) : 1,
                                      0, &dfPct);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}