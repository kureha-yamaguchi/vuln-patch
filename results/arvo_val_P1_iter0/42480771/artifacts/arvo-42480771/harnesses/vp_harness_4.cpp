#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test.grib2"
#endif

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

// Read a big-endian unsigned integer of nbytes from buf (bounds-checked).
static bool be_uint(const uint8_t *buf, size_t buflen, size_t off,
                    size_t nbytes, uint64_t *out)
{
    if (off + nbytes > buflen)
        return false;
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; i++)
        v = (v << 8) | (uint64_t)buf[off + i];
    *out = v;
    return true;
}

/*
 * ORACLE: the root cause of the gbits heap-buffer-overflow is that
 * g2_unpack7 -> simunpack asks gbits to extract ndpts values of nbits each
 * from the Section 7 data buffer, without ever verifying that Section 7 is
 * large enough to contain ndpts*nbits bits. Any correct GRIB2 decoder must
 * refuse (or safely clamp) when the declared data-point count and bit-width
 * require more bytes than Section 7 (and the whole message) actually holds.
 *
 * We walk the GRIB2 section chain from the raw bytes (purely to measure the
 * declared sizes -- we do NOT decode) and, for simple-packing (DRT 5.0),
 * compare the bytes needed against the bytes available. If the file claims
 * more packed data than it carries, the library will read out of bounds in
 * gbits; we report the invariant violation here, before the overflow, so the
 * finding is distinct from the raw ASAN crash and survives a fix that merely
 * suppresses the symptom.
 */
static void check_grib2_section7_invariant(const uint8_t *d, size_t n)
{
    if (n < 16)
        return;
    if (memcmp(d, "GRIB", 4) != 0)
        return;
    // Edition number is byte 7 (0-based).
    if (d[7] != 2)
        return;

    // Total message length is an 8-byte big-endian value at offset 8.
    uint64_t msgLen = 0;
    if (!be_uint(d, n, 8, 8, &msgLen))
        return;
    // Use the smaller of declared and actual available bytes.
    uint64_t avail = (msgLen < (uint64_t)n) ? msgLen : (uint64_t)n;

    size_t pos = 16; // start of Section 1
    uint64_t ndpts = 0;
    bool haveNdpts = false;
    uint64_t nbits = 0;
    bool simplePacking = false;
    bool haveDRT = false;

    // Iterate sections until we reach Section 7 or run out.
    while (pos + 5 <= avail)
    {
        // "7777" marks the end of the message.
        if (pos + 4 <= avail && memcmp(d + pos, "7777", 4) == 0)
            break;

        uint64_t secLen = 0;
        if (!be_uint(d, (size_t)avail, pos, 4, &secLen))
            break;
        if (secLen < 5)
            break; // corrupt section length; let the library handle it
        uint8_t secNum = d[pos + 4];

        if (secNum == 3)
        {
            // Section 3: number of data points is 4-byte BE at offset +6.
            uint64_t v = 0;
            if (be_uint(d, (size_t)avail, pos + 6, 4, &v))
            {
                ndpts = v;
                haveNdpts = true;
            }
        }
        else if (secNum == 5)
        {
            // Section 5: number of data points at +5 (4 bytes),
            // data representation template number at +9 (2 bytes).
            uint64_t v = 0;
            if (be_uint(d, (size_t)avail, pos + 5, 4, &v))
            {
                ndpts = v;
                haveNdpts = true;
            }
            uint64_t drt = 0;
            if (be_uint(d, (size_t)avail, pos + 9, 2, &drt))
            {
                if (drt == 0 || drt == 50)
                {
                    // DRT 5.0 / 5.50 (simple packing). nbits is the
                    // 10th template octet: reference(4) + binscale(2) +
                    // decscale(2) = 8 bytes, then nbits is 1 byte at +19.
                    uint64_t nb = 0;
                    if (be_uint(d, (size_t)avail, pos + 19, 1, &nb))
                    {
                        nbits = nb;
                        simplePacking = true;
                        haveDRT = true;
                    }
                }
            }
        }
        else if (secNum == 7)
        {
            // We have Section 7. Its data payload is secLen - 5 bytes.
            if (haveNdpts && haveDRT && simplePacking && nbits > 0)
            {
                uint64_t payload = (secLen >= 5) ? (secLen - 5) : 0;
                // bits required = ndpts * nbits
                // Guard against multiply overflow for the comparison.
                // bytes needed = ceil(ndpts * nbits / 8)
                // Compare conservatively in bits.
                // required_bytes = (ndpts*nbits + 7) / 8
                // but clamp to avoid uint overflow.
                if (nbits != 0 &&
                    ndpts > ( (uint64_t)-1 ) / nbits)
                {
                    // Multiplication would overflow -> definitely more than
                    // any plausible payload.
                    fprintf(stderr,
                            "[oracle:grib2-sect7-size] ndpts*nbits overflows: "
                            "ndpts=%llu nbits=%llu payload=%llu bytes\n",
                            (unsigned long long)ndpts,
                            (unsigned long long)nbits,
                            (unsigned long long)payload);
                    std::abort();
                }
                uint64_t neededBits = ndpts * nbits;
                uint64_t neededBytes = (neededBits + 7) / 8;
                // Also bound by the actual bytes remaining in the buffer
                // from the start of Section 7's data.
                uint64_t sect7DataStart = pos + 5;
                uint64_t actualAvail =
                    (sect7DataStart <= avail) ? (avail - sect7DataStart) : 0;
                uint64_t usable = (payload < actualAvail) ? payload
                                                          : actualAvail;

                if (neededBytes > usable)
                {
                    fprintf(stderr,
                            "[oracle:grib2-sect7-size] Section 7 too small for "
                            "declared data: need %llu bytes (ndpts=%llu "
                            "nbits=%llu) but only %llu bytes available "
                            "(payload=%llu)\n",
                            (unsigned long long)neededBytes,
                            (unsigned long long)ndpts,
                            (unsigned long long)nbits,
                            (unsigned long long)usable,
                            (unsigned long long)payload);
                    std::abort();
                }
            }
            break;
        }

        // Advance to next section.
        if (secLen == 0)
            break;
        pos += (size_t)secLen;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (10 * 1024 * 1024))
        return 0;

    // 1) Oracle: verify the Section-7 / data-point-count invariant that the
    //    gbits call path silently assumes. This fires BEFORE the library's
    //    out-of-bounds read, on the same input shape.
    check_grib2_section7_invariant(data, size);

    // 2) Anchor: drive the exact PoC bytes through the real public API, the
    //    same mapping the reference harness uses (raw bytes -> in-memory file
    //    -> GDALOpenEx). This reaches GRIBDataset::Open -> ReadGribData ->
    //    ReadGrib2Record -> ... -> gbits.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Explore: open read-only, forcing the GRIB driver path, and also walk
    // the raster bands to push data decoding (LoadData -> ReadGribData).
    const char *const apszDrivers[] = {"GRIB", NULL};
    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers, NULL, NULL);

    if (hDS != NULL)
    {
        int nBands = GDALGetRasterCount(hDS);
        for (int i = 1; i <= nBands && i <= 8; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if (hBand == NULL)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                (int64_t)nXSize * nYSize <= 1024 * 1024)
            {
                // Force the data to actually be read/decoded.
                double *pafScan =
                    (double *)VSIMalloc3(sizeof(double), nXSize, 1);
                if (pafScan)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1, pafScan,
                                 nXSize, 1, GDT_Float64, 0, 0);
                    VSIFree(pafScan);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}