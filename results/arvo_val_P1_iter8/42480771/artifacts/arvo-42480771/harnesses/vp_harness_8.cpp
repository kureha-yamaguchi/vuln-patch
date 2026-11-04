#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Public GDAL C API only; we drive the GRIB driver through GDALOpenEx and then
// force a band read (GRIBRasterBand::LoadData path) via GDALRasterIO.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_NUM_THREADS", "1");
        done = true;
    }
}

// Store a big-endian value of nbytes into dst.
static void PutBE(uint8_t *dst, uint64_t v, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; --i)
    {
        dst[i] = static_cast<uint8_t>(v & 0xff);
        v >>= 8;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We build a GRIB2 message whose outer container is fixed (so the driver
    // takes the GRIB branch immediately), but whose section-3 point count
    // (Nx, Ny) and section lengths are carved from the fuzz bytes. Section 7
    // is deliberately short, so g2_getfld computes ndpts larger than the
    // packed data actually present -> the simunpack/gbits buffer assumption.
    //
    // Layout (classic minimal GRIB2 for simple packing):
    //   Section 0: "GRIB" <res2> disc edition totlen(8)       = 16 bytes
    //   Section 1 (identification)                            = 21 bytes
    //   Section 3 (grid definition, template 3.0)             = 72 bytes
    //   Section 4 (product definition, template 4.0)          = 34 bytes
    //   Section 5 (data representation, template 5.0 simple)  = 21 bytes
    //   Section 6 (bitmap, indicator 255 = none)              = 6 bytes
    //   Section 7 (data) truncated                            = small
    //   Section 8: "7777"                                     = 4 bytes

    // Carve control fields from the fuzz input.
    // First 8 bytes drive Nx, Ny; the rest become section-7 payload bytes.
    uint32_t Nx, Ny;
    const uint8_t *payload = data;
    size_t payloadLen = size;
    if (size >= 8)
    {
        Nx = (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
             (uint32_t(data[2]) << 8) | uint32_t(data[3]);
        Ny = (uint32_t(data[4]) << 24) | (uint32_t(data[5]) << 16) |
             (uint32_t(data[6]) << 8) | uint32_t(data[7]);
        payload = data + 8;
        payloadLen = size - 8;
    }
    else
    {
        // Give libFuzzer the whole range even for tiny inputs.
        Nx = size ? data[0] : 1;
        Ny = size ? data[size - 1] : 1;
        payload = data;
        payloadLen = size;
    }

    // Keep section 7 payload modest so we don't bloat per-exec time, but let
    // it be inconsistent with Nx*Ny.
    size_t s7data = payloadLen;
    if (s7data > 64)
        s7data = 64;

    const int S0 = 16;
    const int S1 = 21;
    const int S3 = 72;
    const int S4 = 34;
    const int S5 = 21;
    const int S6 = 6;
    const int S7 = 5 + static_cast<int>(s7data); // 5-byte header + data
    const int S8 = 4;

    const size_t totLen = S0 + S1 + S3 + S4 + S5 + S6 + S7 + S8;
    uint8_t *msg = static_cast<uint8_t *>(calloc(1, totLen));
    if (!msg)
        return 0;

    size_t off = 0;

    // --- Section 0 ---
    msg[0] = 'G'; msg[1] = 'R'; msg[2] = 'I'; msg[3] = 'B';
    msg[4] = 0; msg[5] = 0;      // reserved
    msg[6] = 0;                  // discipline (meteorological)
    msg[7] = 2;                  // edition 2
    PutBE(msg + 8, totLen, 8);   // total length
    off += S0;

    // --- Section 1 (identification), length 21, section number 1 ---
    PutBE(msg + off, S1, 4);
    msg[off + 4] = 1;            // section number
    // centre, subcentre, tables, sig-ref-time, date, time: leave zeros,
    // set a plausible year so MetaParse doesn't choke early.
    PutBE(msg + off + 12, 2023, 2); // year
    msg[off + 14] = 1;  // month
    msg[off + 15] = 1;  // day
    off += S1;

    // --- Section 3 (grid definition), length 72, section number 3,
    //     grid template 3.0 (lat/lon). We put Nx at octet 31-34, Ny at 35-38
    //     per GDT 3.0 layout (Ni, Nj). Octet offsets within section:
    //       1-4 len, 5 sec#, 6 source, 7-10 numpoints, 11 optlistlen,
    //       12 interp, 13-14 template#, 15.. template.
    //     In template 3.0: shapeOfEarth(15), ... Ni at 31-34, Nj at 35-38.
    {
        uint8_t *s = msg + off;
        PutBE(s, S3, 4);
        s[4] = 3;                       // section number
        s[5] = 0;                       // source of grid def
        // number of data points (octets 7-10): advertise Nx*Ny (may overflow
        // intentionally; feed the whole range to the unpacker assumption).
        uint64_t numpts = static_cast<uint64_t>(Nx) * static_cast<uint64_t>(Ny);
        PutBE(s + 6, numpts & 0xffffffffull, 4);
        s[10] = 0;                      // num octets for optional list
        s[11] = 0;                      // interpretation
        PutBE(s + 12, 0, 2);            // grid definition template = 3.0
        s[14] = 6;                      // shape of earth (6 = spherical 6371229)
        // Ni (number along a parallel) octets 31-34 (0-based 30..33)
        PutBE(s + 30, Nx, 4);
        // Nj (number along a meridian) octets 35-38 (0-based 34..37)
        PutBE(s + 34, Ny, 4);
    }
    off += S3;

    // --- Section 4 (product definition), length 34, section number 4,
    //     template 4.0 ---
    {
        uint8_t *s = msg + off;
        PutBE(s, S4, 4);
        s[4] = 4;                       // section number
        PutBE(s + 5, 0, 2);             // num coord values after template
        PutBE(s + 7, 0, 2);             // product definition template = 4.0
        // leave remaining template bytes zero
    }
    off += S4;

    // --- Section 5 (data representation), length 21, section number 5,
    //     template 5.0 (simple packing) ---
    {
        uint8_t *s = msg + off;
        PutBE(s, S5, 4);
        s[4] = 5;                       // section number
        // number of data points (octets 6-9): same as grid -> ndpts source
        uint64_t numpts = static_cast<uint64_t>(Nx) * static_cast<uint64_t>(Ny);
        PutBE(s + 5, numpts & 0xffffffffull, 4);
        PutBE(s + 9, 0, 2);             // data representation template = 5.0
        // Template 5.0 fields:
        //   11-14 reference value (IEEE float) -> leave 0.0
        //   15-16 binary scale factor
        //   17-18 decimal scale factor
        //   19    number of bits (nbits) -> carve from payload
        uint8_t nbits = 8;
        if (payloadLen > 0)
            nbits = payload[0];         // let fuzzer pick nbits (0..255)
        s[18] = nbits;                  // octet 20 (0-based 19) is nbits
        s[19] = 0;                      // type of original field values
    }
    off += S5;

    // --- Section 6 (bitmap), length 6, section number 6, indicator 255 (none)
    {
        uint8_t *s = msg + off;
        PutBE(s, S6, 4);
        s[4] = 6;                       // section number
        s[5] = 255;                     // bitmap indicator: no bitmap
    }
    off += S6;

    // --- Section 7 (data), truncated. Header 5 bytes + s7data payload ---
    {
        uint8_t *s = msg + off;
        PutBE(s, S7, 4);
        s[4] = 7;                       // section number
        if (s7data > 0)
            memcpy(s + 5, payload, s7data);
    }
    off += S7;

    // --- Section 8 "7777" ---
    msg[off + 0] = '7'; msg[off + 1] = '7';
    msg[off + 2] = '7'; msg[off + 3] = '7';
    off += S8;

    // ---- Oracle: a correct implementation must not try to unpack more data
    // points than the packed data section can supply. Compute what simunpack
    // would require vs. what section 7 actually holds, and flag the
    // contradiction that the unpacker is about to trust. This catches a fix
    // that merely suppresses the symptom while still advancing ndpts past the
    // buffer.
    {
        uint64_t numpts = static_cast<uint64_t>(Nx) * static_cast<uint64_t>(Ny);
        uint64_t nbits = (payloadLen > 0) ? payload[0] : 8;
        // Bytes the unpacker will read from section 7 for simple packing.
        // (nbits==0 is a constant field and reads nothing.)
        if (nbits != 0 && numpts != 0 && numpts <= (1ull << 30))
        {
            uint64_t neededBits = numpts * nbits;
            uint64_t neededBytes = (neededBits + 7) / 8;
            uint64_t haveBytes = s7data;
            // This is the exact precondition gbits assumes. It is purely a
            // diagnostic: we don't abort here (the library may legitimately
            // reject the message earlier), but we report when the advertised
            // geometry provably exceeds the packed bytes, which is the
            // sibling condition this harness explores.
            if (neededBytes > haveBytes &&
                neededBytes - haveBytes > (uint64_t)totLen)
            {
                // Grossly inconsistent: the message is far too small for its
                // advertised point count. Correct code must reject before
                // reaching gbits; note it for post-mortem triage.
                fprintf(stderr,
                        "[oracle:grib_ndpts_vs_sect7] needBytes=%llu "
                        "haveBytes=%llu totLen=%llu\n",
                        (unsigned long long)neededBytes,
                        (unsigned long long)haveBytes,
                        (unsigned long long)totLen);
                // Do not abort: this is an expected-reject input, not a bug by
                // itself. The real evidence is whether the driver overruns.
            }
        }
    }

    // Hand the in-memory GRIB2 message to the driver.
    const char *memName = "/vsimem/grib_h6_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        memName, reinterpret_cast<GByte *>(msg), totLen, FALSE);
    if (!fp)
    {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpenEx(memName, GDAL_OF_RASTER, allowed, nullptr, nullptr);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(memName);
        free(msg);
        return 0;
    }

    if (hDS)
    {
        // NEW ROUTE: drive a band read, which goes through
        // GRIBRasterBand::LoadData -> ReadGribData -> ReadGrib2Record ->
        // unpk_grib2 -> g2_getfld -> g2_unpack7 -> simunpack -> gbits,
        // a path GRIBDataset::Open's inventory read does not take the same
        // way (LoadData is the other caller of ReadGribData).
        try
        {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0)
                    continue;
                // Clamp the read window so we don't allocate huge buffers,
                // but still force LoadData to unpack the field.
                int rx = nXSize > 16 ? 16 : nXSize;
                int ry = nYSize > 16 ? 16 : nYSize;
                std::size_t count = static_cast<std::size_t>(rx) *
                                    static_cast<std::size_t>(ry);
                double *buf = static_cast<double *>(
                    malloc(count * sizeof(double)));
                if (!buf)
                    continue;
                GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, buf, rx, ry,
                             GDT_Float64, 0, 0);
                free(buf);
            }
        }
        catch (...)
        {
            // swallow; harness must not abort on library exceptions
        }

        try
        {
            GDALClose(hDS);
        }
        catch (...)
        {
        }
    }

    CPLPopErrorHandler();
    VSIUnlink(memName);
    free(msg);
    return 0;
}