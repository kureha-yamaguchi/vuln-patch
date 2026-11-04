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

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

// Read a big-endian unsigned integer of nbytes from buf at offset off.
// Returns false if it would read out of bounds.
static bool read_be(const uint8_t *buf, size_t size, size_t off,
                    int nbytes, uint64_t *out)
{
    if (off + (size_t)nbytes > size)
        return false;
    uint64_t v = 0;
    for (int i = 0; i < nbytes; i++)
        v = (v << 8) | (uint64_t)buf[off + i];
    *out = v;
    return true;
}

// Independent, read-only scan of the GRIB2 message to check the SAME size
// relation that gbits/simunpack assume: that the Section 7 data actually
// contains at least ndpts*nbits bits for a simple-packed (DRT 5.0) field.
//
// This mirrors the root cause: g2_unpack7 -> simunpack -> gbits reads
// ndpts*nbits bits out of cpack (which points into the GRIB message buffer)
// without ever verifying the packed section is that large. A correct
// implementation must never request more bits than the message provides.
static void oracle_check_grib2(const uint8_t *data, size_t size)
{
    // Need at least "GRIB" + sect0 (16 bytes).
    if (size < 16)
        return;
    if (memcmp(data, "GRIB", 4) != 0)
        return;
    // Edition number is byte 7 (0-based).
    if (data[7] != 2)
        return;

    // Total message length is bytes 8..15 (8-byte big endian).
    uint64_t totalLen = 0;
    if (!read_be(data, size, 8, 8, &totalLen))
        return;
    // Clamp scan to what we actually have.
    size_t msgEnd = (totalLen != 0 && totalLen <= size)
                        ? (size_t)totalLen
                        : size;

    size_t pos = 16;  // after Section 0

    // Track the number of data points (ndpts) learned from Section 5.
    bool haveDRT = false;
    uint64_t ndpts = 0;
    uint64_t drtNum = 0;
    uint64_t nbits = 0;  // idrstmpl[3] for DRT 5.0

    // Walk sections until the "7777" end marker or message end.
    int guard = 0;
    while (pos + 5 <= msgEnd && guard++ < 1000)
    {
        // End marker?
        if (pos + 4 <= msgEnd && memcmp(data + pos, "7777", 4) == 0)
            break;

        uint64_t secLen = 0;
        if (!read_be(data, size, pos, 4, &secLen))
            break;
        if (secLen < 5)
            break;  // malformed; let the library handle it
        uint64_t secNum = data[pos + 4];

        // Guard against overruns in our own scan.
        if (pos + (size_t)secLen > msgEnd)
        {
            // Section claims to extend past the message; do not overread.
            // This is itself suspicious but the library may reject it; stop.
            return;
        }

        if (secNum == 5)
        {
            // Section 5 (Data Representation Section).
            // Bytes: [0..3] length, [4] secnum=5,
            //        [5..8] number of data points (4 bytes),
            //        [9..10] Data Representation Template Number (2 bytes),
            //        [11..] template.
            uint64_t v = 0;
            if (read_be(data, size, pos + 5, 4, &v))
                ndpts = v;
            if (read_be(data, size, pos + 9, 2, &v))
                drtNum = v;

            if (drtNum == 0)
            {
                // DRT 5.0 simple packing template:
                //   octets 12-15: reference value (R) (4 bytes IEEE)
                //   octets 16-17: binary scale factor (E) (2 bytes)
                //   octets 18-19: decimal scale factor (D) (2 bytes)
                //   octet  20   : number of bits used for each packed value
                // In 0-based offsets from section start that is byte 19.
                if (pos + 20 <= msgEnd)
                {
                    nbits = data[pos + 19];
                    haveDRT = true;
                }
            }
        }
        else if (secNum == 7)
        {
            // Section 7 (Data Section). Payload begins after the 5-byte
            // header; its length is secLen - 5 bytes.
            if (haveDRT && drtNum == 0 && nbits > 0)
            {
                uint64_t availBits = (secLen - 5) * 8ULL;
                // This is exactly what gbits(cpack, ifld, 0, nbits, 0, ndpts)
                // will read: ndpts values of nbits bits each.
                uint64_t neededBits = ndpts * nbits;

                // Also check against bytes actually present in the file,
                // since the library's cpack pointer indexes into the real
                // buffer, not into a secLen-bounded view.
                uint64_t bytesAfterHeader =
                    (msgEnd > pos + 5) ? (uint64_t)(msgEnd - (pos + 5)) : 0;
                uint64_t availBitsReal = bytesAfterHeader * 8ULL;

                if (neededBits > availBits || neededBits > availBitsReal)
                {
                    fprintf(stderr,
                            "[oracle:grib_sect7_underflow] simple-packed GRIB2 "
                            "field requests %llu bits (ndpts=%llu * nbits=%llu) "
                            "but Section 7 provides only %llu bits "
                            "(file provides %llu bits)\n",
                            (unsigned long long)neededBits,
                            (unsigned long long)ndpts,
                            (unsigned long long)nbits,
                            (unsigned long long)availBits,
                            (unsigned long long)availBitsReal);
                    std::abort();
                }
            }
        }

        pos += (size_t)secLen;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // 1) Independent root-cause oracle, computed directly from the bytes.
    //    This fires on the SAME size-violation that gbits/simunpack assume
    //    away, independently of (and typically before) any sanitizer report,
    //    so it still adds evidence even when the heap-overflow is suppressed.
    oracle_check_grib2(data, size);

    // 2) Drive the SAME input through the GRIB reader via the public GDAL
    //    open API, same bytes-to-API mapping as the reference harness: the
    //    buffer is exposed as an in-memory file and opened by filename.
    GDALAllRegister();

    static const char *szFilename = "/vsimem/grib_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        szFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so we drive the region of interest and
    // avoid letting some other driver claim the file.
    const char *const apszAllowed[] = { "GRIB", NULL };
    GDALDatasetH hDS = GDALOpenEx(szFilename, GDAL_OF_RASTER,
                                  apszAllowed, NULL, NULL);
    if (hDS != NULL)
    {
        // Touch band data to drive LoadData()/ReadGribData() on the
        // (sibling) raster-read path as well, exercising the unpacker again.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == NULL)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Read a single scanline to trigger decoding without huge allocs.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            double adfLine[256];
            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                         adfLine, nReadX, 1, GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(szFilename);

    return 0;
}