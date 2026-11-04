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

// One-time library init.
static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

// Little-endian writers.
static void put16(unsigned char* p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32(unsigned char* p, uint32_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff; }

// Build a minimal classic little-endian TIFF whose StripOffsets /
// StripByteCounts tags declare a tdir_count LARGER than the actual data
// stored for them. libtiff will truncate the arrays via
// TIFFReadDirEntryLong8ArrayWithLimit, so td_nstrips / allocation can be
// smaller than the directory-entry tdir_count that IsBlockAvailable trusts.
//
// The fuzzer controls: image width, height, rows-per-strip, the declared
// strip-tag counts, and the actual number of offset/bytecount array entries
// stored in the file. Those are exactly the fields named in the root cause.
static std::string BuildTiff(const uint8_t* data, size_t size)
{
    // Carve controlling fields from the fuzz bytes. Give the fuzzer full range.
    uint32_t width       = 1;
    uint32_t height      = 1;
    uint32_t rowsperstrip= 1;
    uint32_t declCount   = 1;   // tdir_count placed in StripOffsets/StripByteCounts
    uint32_t actualCount = 1;   // number of entries actually written into the arrays

    if( size >= 20 )
    {
        width        = ((uint32_t)data[0] | ((uint32_t)data[1]<<8)) & 0xffff;
        height       = ((uint32_t)data[2] | ((uint32_t)data[3]<<8)) & 0xffff;
        rowsperstrip = ((uint32_t)data[4] | ((uint32_t)data[5]<<8)) & 0xffff;
        declCount    = ((uint32_t)data[6] | ((uint32_t)data[7]<<8) |
                        ((uint32_t)data[8]<<16) | ((uint32_t)data[9]<<24));
        actualCount  = ((uint32_t)data[10] | ((uint32_t)data[11]<<8));
    }

    if( width == 0 ) width = 1;
    if( height == 0 ) height = 1;
    if( rowsperstrip == 0 ) rowsperstrip = 1;

    // Keep the declared tag count in a range where the directory-entry value
    // is larger than the actually-stored array, but bound the file size so
    // the fuzzer stays fast. declCount drives tdir_count that IsBlockAvailable
    // indexes against; actualCount drives the limited allocation.
    declCount   = declCount % 8192;
    if( declCount == 0 ) declCount = 1;
    actualCount = actualCount % (declCount + 1);
    if( actualCount == 0 ) actualCount = 1;

    // Layout:
    //   [0..7]   header: II*\0 + offset to IFD
    //   IFD at a fixed offset
    //   out-of-line arrays for StripOffsets / StripByteCounts
    //
    // We store only `actualCount` LONG entries for each strip array but set the
    // tag's tdir_count to `declCount`. libtiff reads only as many as fit in the
    // file (limited), so the resulting strile arrays are shorter than declCount.

    const uint16_t nTags = 9;

    // Offsets region after header.
    uint32_t ifdOffset = 8;
    uint32_t ifdSize   = 2 + nTags*12 + 4;
    uint32_t arrOffBytes = actualCount * 4;   // LONG array for offsets
    uint32_t arrCntBytes = actualCount * 4;   // LONG array for bytecounts

    uint32_t offArrayOffset = ifdOffset + ifdSize;
    uint32_t cntArrayOffset = offArrayOffset + arrOffBytes;
    uint32_t dataOffset     = cntArrayOffset + arrCntBytes;

    // Minimal image data: just one byte so offsets point somewhere valid-ish.
    uint32_t dataBytes = 16;

    std::string buf;
    buf.resize(dataOffset + dataBytes, 0);
    unsigned char* p = reinterpret_cast<unsigned char*>(&buf[0]);

    // Header.
    p[0]='I'; p[1]='I';
    put16(p+2, 42);
    put32(p+4, ifdOffset);

    unsigned char* ifd = p + ifdOffset;
    put16(ifd, nTags);
    unsigned char* e = ifd + 2;

    auto writeTag = [&](uint16_t tag, uint16_t type, uint32_t count, uint32_t value)
    {
        put16(e+0, tag);
        put16(e+2, type);
        put32(e+4, count);
        put32(e+8, value);
        e += 12;
    };

    // TIFF type codes: SHORT=3, LONG=4.
    // Tags must be in ascending order.
    writeTag(256, 3, 1, width);          // ImageWidth
    writeTag(257, 3, 1, height);         // ImageLength
    writeTag(258, 3, 1, 8);              // BitsPerSample = 8 (byte band)
    writeTag(259, 3, 1, 1);              // Compression = none
    writeTag(262, 3, 1, 1);             // PhotometricInterpretation = BlackIsZero
    // StripOffsets: declare declCount but store only actualCount entries.
    writeTag(273, 4, declCount, offArrayOffset);     // StripOffsets
    writeTag(277, 3, 1, 1);             // SamplesPerPixel = 1
    writeTag(278, 3, 1, rowsperstrip);  // RowsPerStrip
    // StripByteCounts: declare declCount but store only actualCount entries.
    writeTag(279, 4, declCount, cntArrayOffset);     // StripByteCounts

    // Next IFD offset = 0.
    put32(e, 0);

    // Fill the (truncated) strip offset / bytecount arrays.
    unsigned char* offArr = p + offArrayOffset;
    unsigned char* cntArr = p + cntArrayOffset;
    for( uint32_t i = 0; i < actualCount; ++i )
    {
        put32(offArr + i*4, dataOffset);
        put32(cntArr + i*4, dataBytes);
    }

    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 12 )
        return 0;

    std::string tiff = BuildTiff(data, size);

    // Force the internal-libtiff deferred-strile path and read-only open.
    CPLSetConfigOption("GTIFF_DIRECT_IO", "NO");

    const char* pszFile = "/vsimem/h1_in.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFile,
        reinterpret_cast<GByte*>(const_cast<char*>(tiff.data())),
        static_cast<vsi_l_offset>(tiff.size()),
        FALSE /* do not take ownership */);
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Route in: open read-only (GA_ReadOnly, DEFER_STRILE_LOAD dialect) and
    // drive IReadBlock / RasterIO on band 1 to force block loads, which call
    // GTiffRasterBand::IReadBlock -> IsBlockAvailable along a path CreateCopy
    // does not take.
    GDALDatasetH hDS = GDALOpen(pszFile, GA_ReadOnly);
    if( hDS != NULL )
    {
        int nBands = GDALGetRasterCount(hDS);
        for( int b = 1; b <= nBands && b <= 4; ++b )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if( hBand == NULL )
                continue;

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            int nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
            int nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;

            // Bound the sweep but let the fuzzer hit high block ids; a block id
            // up to (declCount-1) exercises IsBlockAvailable's tdir_count-trusting
            // index whose array may be shorter.
            if( nBlocksPerRow > 4096 ) nBlocksPerRow = 4096;
            if( nBlocksPerCol > 4096 ) nBlocksPerCol = 4096;

            // 1) Direct block reads -> IReadBlock -> IsBlockAvailable.
            void* pBlock = VSIMalloc(
                (size_t)nBXSize * (size_t)nBYSize *
                (size_t)GDALGetDataTypeSizeBytes(GDALGetRasterDataType(hBand)));
            if( pBlock != NULL )
            {
                for( int iy = 0; iy < nBlocksPerCol; ++iy )
                {
                    for( int ix = 0; ix < nBlocksPerRow; ++ix )
                    {
                        GDALReadBlock(hBand, ix, iy, pBlock);
                    }
                }
                VSIFree(pBlock);
            }

            // 2) RasterIO over the whole band -> also forces IReadBlock.
            if( nXSize > 0 && nYSize > 0 )
            {
                GDALDataType eDT = GDALGetRasterDataType(hBand);
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                // Cap the buffer to keep per-input work small.
                int rX = nXSize, rY = nYSize;
                if( (size_t)rX * rY > 1u<<20 )
                {
                    rX = (rX > 1024) ? 1024 : rX;
                    rY = (rY > 1024) ? 1024 : rY;
                }
                if( rX > 0 && rY > 0 )
                {
                    size_t nBufSize = (size_t)rX * (size_t)rY * (size_t)nDTSize;
                    void* pBuf = VSIMalloc(nBufSize);
                    if( pBuf != NULL )
                    {
                        GDALRasterIO(hBand, GF_Read, 0, 0, rX, rY,
                                     pBuf, rX, rY, eDT, 0, 0);
                        VSIFree(pBuf);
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