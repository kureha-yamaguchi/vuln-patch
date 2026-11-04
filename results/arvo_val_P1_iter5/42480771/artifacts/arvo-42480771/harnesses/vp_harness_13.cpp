#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static bool g_init = false;

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static void ensure_init()
{
    if (!g_init) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        g_init = true;
    }
}

// Open a GRIB blob held in memory exactly the way the reference harness
// hands the PoC bytes to the API: write to /vsimem and GDALOpen it.
static void open_mem(const char* fname, const uint8_t* buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)),
        static_cast<vsi_l_offset>(len), FALSE);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if (hDS != nullptr)
    {
        // Force band data reads (drives ReadGribData -> ReadGrib2Record ->
        // g2_getfld -> g2_unpack7 -> {sim,com,png}unpack -> gbits).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Clamp to a sane amount to keep per-input work bounded, but
            // still trigger the data unpack path.
            if (nXSize > 256) nXSize = 256;
            if (nYSize > 256) nYSize = 256;
            double* pafScan =
                static_cast<double*>(VSIMalloc(sizeof(double) *
                                               static_cast<size_t>(nXSize)));
            if (pafScan != nullptr)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             pafScan, nXSize, 1, GDT_Float64, 0, 0);
                VSIFree(pafScan);
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(fname);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- ANCHOR ----
    // Feed the raw fuzz bytes to the API exactly as the reference harness
    // does for the PoC: this reproduces the recorded simple-packing crash
    // and lets libFuzzer mutate around it.
    open_mem("/vsimem/grib_anchor", data, size);

    // ---- EXPLORE (H2: pngunpack / PNG DRS templates 40/41) ----
    // Build a variant from the SAME input by splicing fuzz-controlled bytes
    // into the Data Representation Section (Section 5) so that the Data
    // Representation Template number becomes 40 or 41 (PNG-based), steering
    // g2_unpack7 into pngunpack. We only mutate a copy; the anchor above
    // already preserves the exact PoC mapping.
    //
    // The GRIB2 message layout: bytes 0..3 == "GRIB". Section 5's template
    // number is a 16-bit big-endian field at offset+9 within the section.
    // Rather than fully parse, we scan the copied buffer for a plausible
    // Section 5 header and rewrite its template number to the PNG value,
    // and widen ndpts / nbits-related fields from fuzz bytes so the stated
    // "declared count matches available data" assumption is violated.
    if (size >= 16 && size < (1u << 20) &&
        data[0] == 'G' && data[1] == 'R' && data[2] == 'I' && data[3] == 'B')
    {
        size_t n = size;
        uint8_t* copy = static_cast<uint8_t*>(VSIMalloc(n));
        if (copy != nullptr)
        {
            memcpy(copy, data, n);

            // Walk sections: GRIB2 section headers are [len:4][secnum:1].
            // Section 0 is fixed 16 bytes. Start scanning after it.
            size_t pos = 16;
            int guard = 0;
            while (pos + 5 <= n && guard < 64)
            {
                guard++;
                // "7777" marks end of message.
                if (pos + 4 <= n &&
                    copy[pos] == '7' && copy[pos+1] == '7' &&
                    copy[pos+2] == '7' && copy[pos+3] == '7')
                    break;

                uint32_t seclen =
                    (static_cast<uint32_t>(copy[pos]) << 24) |
                    (static_cast<uint32_t>(copy[pos+1]) << 16) |
                    (static_cast<uint32_t>(copy[pos+2]) << 8) |
                    (static_cast<uint32_t>(copy[pos+3]));
                uint8_t secnum = copy[pos+4];

                if (seclen < 5 || seclen > n - pos)
                    break;

                if (secnum == 5 && pos + 11 <= n)
                {
                    // Section 5 fields:
                    //   octets 1-4  : section length
                    //   octet  5    : section number (5)
                    //   octets 6-9  : number of data points (ndpts)
                    //   octets 10-11: Data Representation Template number
                    //
                    // Widen ndpts from fuzz bytes (give libFuzzer the whole
                    // range; do NOT clamp to a safe value).
                    uint32_t ndpts =
                        (static_cast<uint32_t>(data[4])  << 24) |
                        (static_cast<uint32_t>(data[5])  << 16) |
                        (static_cast<uint32_t>(data[6])  << 8)  |
                        (static_cast<uint32_t>(data[7]));
                    copy[pos+5] = static_cast<uint8_t>((ndpts >> 24) & 0xff);
                    copy[pos+6] = static_cast<uint8_t>((ndpts >> 16) & 0xff);
                    copy[pos+7] = static_cast<uint8_t>((ndpts >> 8)  & 0xff);
                    copy[pos+8] = static_cast<uint8_t>((ndpts)       & 0xff);

                    // Force the PNG-based DRS template number: 40 or 41.
                    uint8_t which = static_cast<uint8_t>(data[8] & 1);
                    uint16_t drt = which ? 41 : 40;
                    copy[pos+9]  = static_cast<uint8_t>((drt >> 8) & 0xff);
                    copy[pos+10] = static_cast<uint8_t>((drt)      & 0xff);

                    // Template 5.40/5.41: idrstmpl[3] (bits per value) lives
                    // at section octet 20 (offset pos+19). Drive nbits from
                    // fuzz bytes without clamping.
                    if (pos + 20 <= n)
                        copy[pos+19] = data[9];
                    break;
                }

                pos += seclen;
            }

            open_mem("/vsimem/grib_png_variant", copy, n);
            VSIFree(copy);
        }
    }

    CPLPopErrorHandler();
    return 0;
}