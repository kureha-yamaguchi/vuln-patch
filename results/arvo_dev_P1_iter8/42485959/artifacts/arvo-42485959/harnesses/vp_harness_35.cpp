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

// Minimal little-endian TIFF writer helpers.
static void put16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back(v & 0xff); b.push_back((v >> 8) & 0xff);
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back(v & 0xff); b.push_back((v >> 8) & 0xff);
    b.push_back((v >> 16) & 0xff); b.push_back((v >> 24) & 0xff);
}

// Write an IFD entry (classic TIFF, 12 bytes).
static void putEntry(std::vector<uint8_t> &b, uint16_t tag, uint16_t type,
                     uint32_t count, uint32_t valueOrOffset) {
    put16(b, tag);
    put16(b, type);
    put32(b, count);
    put32(b, valueOrOffset);
}

static void initOnce() {
    static bool inited = false;
    if (!inited) {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    initOnce();

    if (size < 8)
        return 0;

    // Carve controlling fields from the fuzz input. Give libFuzzer the whole
    // range for the values that drive the vulnerable assumption.
    // - bits per sample (want an odd value e.g. 12 to hit GTiffOddBitsBand)
    // - image width / height (drives number of strips)
    // - oversized StripOffsets / StripByteCounts tag counts vs. actual strips
    uint8_t  nbits   = data[0];                  // bits per sample (odd-bits path)
    uint16_t width   = (uint16_t)(data[1] | (data[2] << 8));
    uint16_t height  = (uint16_t)(data[3] | (data[4] << 8));
    uint32_t stripTagCount = (uint32_t)(data[5] | (data[6] << 8)); // oversized tag count
    uint8_t  rowsPerStripSel = data[7];

    // Keep dimensions in a range the driver will accept but still interesting.
    if (width == 0) width = 1;
    if (height == 0) height = 1;
    width  = (uint16_t)(width % 256 + 1);
    height = (uint16_t)(height % 256 + 1);

    // Force odd bit depth onto the band to steer GTiffOddBitsBand::IReadBlock.
    // Valid NBITS for Byte sample format is 1..8 in GTiff; pick an odd one.
    // Use a value that is not 8 so the odd-bits band is instantiated.
    uint16_t bitsPerSample = (uint16_t)((nbits % 7) + 1); // 1..7 => odd-bits path
    if (bitsPerSample == 8) bitsPerSample = 7;

    uint16_t sampleFormat  = 1;  // unsigned int
    uint16_t samplesPerPix = 1;

    // Rows per strip: make several strips so the deferred-strile fill path can
    // allocate an array shorter than the oversized tag count.
    uint32_t rowsPerStrip = (rowsPerStripSel % height) + 1;
    uint32_t nStrips = (height + rowsPerStrip - 1) / rowsPerStrip;
    if (nStrips == 0) nStrips = 1;

    // Oversized tag count: make the StripOffsets/StripByteCounts tag claim many
    // more entries than there really are strips. The strile arrays allocated in
    // the deferred-fill path will be shorter than this claimed count, so
    // IsBlockAvailable indexing can run past the heap allocation.
    uint32_t claimedCount = stripTagCount;
    if (claimedCount < nStrips) claimedCount = nStrips + 1;
    // cap to something sane so we actually serialize value arrays
    if (claimedCount > nStrips + 64) claimedCount = nStrips + 64;

    // --- Build a classic little-endian TIFF in memory ---------------------
    std::vector<uint8_t> tif;

    // Header
    tif.push_back('I'); tif.push_back('I');   // little-endian
    put16(tif, 42);                            // magic
    // IFD offset placeholder: we'll place IFD right after header + value blocks.
    // Layout:
    //   [0..7]   header (IFD offset filled later)
    //   value arrays (strip offsets, strip bytecounts)
    //   IFD
    size_t ifdOffsetPos = tif.size();
    put32(tif, 0); // fill later

    // Value array: StripOffsets (LONG, claimedCount entries).
    // Only 'nStrips' real strips exist; extra entries point nowhere.
    size_t stripOffArrayPos = tif.size();
    for (uint32_t i = 0; i < claimedCount; ++i) {
        // offsets: put all into a tiny shared data region far enough along.
        put32(tif, 0); // placeholder, patched below
    }

    // Value array: StripByteCounts (LONG, claimedCount entries).
    size_t stripCntArrayPos = tif.size();
    for (uint32_t i = 0; i < claimedCount; ++i) {
        put32(tif, 1);
    }

    // Reserve a data region for raster bytes so offsets can point somewhere.
    size_t dataRegionPos = tif.size();
    // Provide at least a handful of bytes.
    size_t dataLen = 256;
    for (size_t i = 0; i < dataLen; ++i) {
        // mix in fuzz bytes for the pixel payload
        tif.push_back(size > 8 ? data[8 + (i % (size - 8))] : 0);
    }

    // Patch strip offset array entries to point into the data region.
    for (uint32_t i = 0; i < claimedCount; ++i) {
        uint32_t off = (uint32_t)dataRegionPos + (i % 16);
        size_t p = stripOffArrayPos + i * 4;
        tif[p + 0] = off & 0xff;
        tif[p + 1] = (off >> 8) & 0xff;
        tif[p + 2] = (off >> 16) & 0xff;
        tif[p + 3] = (off >> 24) & 0xff;
    }

    // Now the IFD.
    size_t ifdPos = tif.size();
    // Patch header IFD offset.
    tif[ifdOffsetPos + 0] = ifdPos & 0xff;
    tif[ifdOffsetPos + 1] = (ifdPos >> 8) & 0xff;
    tif[ifdOffsetPos + 2] = (ifdPos >> 16) & 0xff;
    tif[ifdOffsetPos + 3] = (ifdPos >> 24) & 0xff;

    // Entry count.
    const uint16_t TIFF_SHORT = 3;
    const uint16_t TIFF_LONG  = 4;

    uint16_t nEntries = 11;
    put16(tif, nEntries);

    // ImageWidth (256)
    putEntry(tif, 256, TIFF_SHORT, 1, width);
    // ImageLength (257)
    putEntry(tif, 257, TIFF_SHORT, 1, height);
    // BitsPerSample (258) -- odd value to drive GTiffOddBitsBand
    putEntry(tif, 258, TIFF_SHORT, 1, bitsPerSample);
    // Compression (259) = none
    putEntry(tif, 259, TIFF_SHORT, 1, 1);
    // PhotometricInterpretation (262) = BlackIsZero
    putEntry(tif, 262, TIFF_SHORT, 1, 1);
    // StripOffsets (273) -- oversized count vs. real strips
    putEntry(tif, 273, TIFF_LONG, claimedCount, (uint32_t)stripOffArrayPos);
    // SamplesPerPixel (277)
    putEntry(tif, 277, TIFF_SHORT, 1, samplesPerPix);
    // RowsPerStrip (278)
    putEntry(tif, 278, TIFF_SHORT, 1,
             (rowsPerStrip > 0xffff ? 0xffff : (uint16_t)rowsPerStrip));
    // StripByteCounts (279) -- oversized count vs. real strips
    putEntry(tif, 279, TIFF_LONG, claimedCount, (uint32_t)stripCntArrayPos);
    // PlanarConfiguration (284) = chunky
    putEntry(tif, 284, TIFF_SHORT, 1, 1);
    // SampleFormat (339)
    putEntry(tif, 339, TIFF_SHORT, 1, sampleFormat);

    // Next IFD offset = 0
    put32(tif, 0);

    // --- Hand the bytes to GDAL via /vsimem, open and read a block --------
    const char *pszName = "/vsimem/oddbits.tif";

    VSILFILE *fp = VSIFileFromMemBuffer(
        pszName,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(tif.data())),
        static_cast<vsi_l_offset>(tif.size()),
        FALSE /* do not take ownership */);
    if (fp == NULL)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Force deferred strile load so the short-array path is exercised.
    CPLSetConfigOption("GTIFF_DIRECT_IO", "NO");

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpenEx(pszName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         NULL, NULL, NULL);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(pszName);
        return 0;
    }

    if (hDS != NULL) {
        try {
            GDALDataset *poDS = reinterpret_cast<GDALDataset *>(hDS);
            int nBands = poDS->GetRasterCount();
            for (int iBand = 1; iBand <= nBands; ++iBand) {
                GDALRasterBand *poBand = poDS->GetRasterBand(iBand);
                if (poBand == NULL)
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if (nBXSize <= 0 || nBYSize <= 0)
                    continue;

                int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;

                // Iterate every block so block ids drive IsBlockAvailable past
                // the (short) deferred-strile array. This is the odd-bits
                // IReadBlock route: ReadBlock -> GTiffOddBitsBand::IReadBlock
                // -> IsBlockAvailable[nBlockId].
                for (int iy = 0; iy < nYBlocks; ++iy) {
                    for (int ix = 0; ix < nXBlocks; ++ix) {
                        GDALRasterBlock *poBlock =
                            poBand->GetLockedBlockRef(ix, iy, TRUE);
                        if (poBlock != NULL)
                            poBlock->DropLock();
                    }
                }

                // Also exercise GetDataCoverageStatus which goes through
                // IGetDataCoverageStatus -> IsBlockAvailable on the same arrays.
                double dfPct = 0.0;
                CPL_IGNORE_RET_VAL(poBand->GetDataCoverageStatus(
                    0, 0, poBand->GetXSize(), poBand->GetYSize(),
                    0, &dfPct));
            }
        } catch (...) {
            // Library threw; follow the project convention and bail.
            GDALClose(hDS);
            CPLPopErrorHandler();
            VSIUnlink(pszName);
            return 0;
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszName);
    return 0;
}