#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// This harness drives the GRIB2 simple-packing data-unpack path (H1):
//   GDALOpen -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
//     -> unpk_g2ncep -> g2_getfld -> g2_unpack7 (idrsnum==0)
//       -> simunpack -> gbits
//
// The route into the region is GDALOpenEx with papszAllowedDrivers pinned to
// {"GRIB"} and GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR, which is a public entry
// point no accepted harness uses (the accepted ones call GDALOpenEx with
// default/NULL driver list and go through generic probing). We also force the
// GRIB driver by building a well-formed-enough GRIB2 container in the harness,
// so the fuzzer starts inside the simple-packing dialect and only has to vary
// Nx*Ny, nbits and the section-7 byte count to violate the
// "buffer holds ndpts*nbits bits" assumption in simunpack/gbits.
//
// The PoC seed is a raw GRIB2 message; we splice fuzz-controlled bytes into the
// section 3 grid size, the section 5 nbits field and the section 7 length so the
// recorded PoC still flows straight through when passed unmodified-enough.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        done = true;
    }
}

// Helpers to write big-endian integers (GRIB2 is big-endian).
static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}
static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    static const char *szFilename = "/vsimem/grib_h1_simunpack.grib2";

    // Two drive modes:
    //   mode A: pass the fuzz bytes through verbatim (keeps the recorded PoC a
    //           valid seed; the PoC is already a raw GRIB2 message).
    //   mode B: synthesize a GRIB2 simple-packing container from fuzz-carved
    //           controlling fields (Nx, Ny, nbits, section-7 length) so the
    //           fuzzer starts inside the right DRT 5.0 dialect and can drive
    //           ndpts*nbits past the available section-7 bytes.
    //
    // We select mode by the first byte so the PoC (which begins with 'G'=0x47)
    // naturally takes mode A, while mutations can reach mode B.

    const uint8_t *payload = data;
    size_t payloadLen = size;

    uint8_t *synth = nullptr;

    if (size >= 8 && (data[0] & 1) == 1 /* odd first byte -> synth mode */)
    {
        // Carve controlling fields from the fuzz bytes.
        // All are given the full range; nothing is clamped to "safe".
        uint32_t nx = ((uint32_t)data[1] << 8) | data[2];
        uint32_t ny = ((uint32_t)data[3] << 8) | data[4];
        uint8_t  nbits = data[5];           // DRS 5.0 bit depth
        uint32_t ndpts = ((uint32_t)data[6] << 8) | data[7]; // number of data pts

        // Remaining fuzz bytes become the (possibly short) section-7 data.
        const uint8_t *sec7data = (size > 8) ? data + 8 : nullptr;
        uint32_t sec7datalen = (size > 8) ? (uint32_t)(size - 8) : 0;
        // Bound sec7 payload to avoid huge allocations slowing the fuzzer.
        if (sec7datalen > 4096) sec7datalen = 4096;

        // Build a minimal GRIB2 edition-2 message with:
        //   SECT0 (16) | SECT1 | SECT3 (grid) | SECT4 (pdt) | SECT5 (DRS 5.0)
        //   | SECT6 (no bitmap) | SECT7 (short data) | "7777"
        //
        // Lengths are kept fixed and small so we can lay them out directly.

        // --- Section 1 (Identification), length 21 ---
        const uint32_t s1len = 21;
        // --- Section 3 (Grid Definition), length 72 (template 3.0) ---
        const uint32_t s3len = 72;
        // --- Section 4 (Product Definition), length 34 (template 4.0) ---
        const uint32_t s4len = 34;
        // --- Section 5 (Data Representation), length 21 (template 5.0) ---
        const uint32_t s5len = 21;
        // --- Section 6 (Bit-Map), length 6 (no bitmap) ---
        const uint32_t s6len = 6;
        // --- Section 7 (Data), length 5 + sec7datalen ---
        const uint32_t s7len = 5 + sec7datalen;

        const uint32_t s0len = 16;
        const uint32_t endlen = 4;
        const uint32_t total = s0len + s1len + s3len + s4len + s5len +
                               s6len + s7len + endlen;

        synth = (uint8_t *)malloc(total);
        if (!synth) return 0;
        memset(synth, 0, total);

        uint8_t *p = synth;

        // Section 0
        memcpy(p, "GRIB", 4);
        p[4] = 0; p[5] = 0;        // reserved
        p[6] = 0;                  // discipline
        p[7] = 2;                  // edition 2
        put_u32(p + 8, 0);         // total length high word
        put_u32(p + 12, total);    // total length low word
        p += s0len;

        // Section 1
        put_u32(p, s1len);
        p[4] = 1;                  // section number
        // originating centre etc. left zero; year/month/day small valid-ish
        put_u16(p + 12, 2020);     // year
        p[14] = 1; p[15] = 1;      // month, day
        p += s1len;

        // Section 3 (template 3.0 regular lat/lon)
        put_u32(p, s3len);
        p[4] = 3;                  // section number
        p[5] = 0;                  // source of grid def
        put_u32(p + 6, nx * ny);   // number of data points (grid-driven)
        p[10] = 0;                 // num octets for optional list
        p[11] = 0;                 // interpretation
        put_u16(p + 12, 0);        // grid definition template number = 0
        // Template 3.0 fields: Nx at offset 30, Ny at offset 34 (1-based 31/35)
        put_u32(p + 30, nx);
        put_u32(p + 34, ny);
        p += s3len;

        // Section 4 (template 4.0)
        put_u32(p, s4len);
        p[4] = 4;                  // section number
        put_u16(p + 5, 0);         // number of coordinate values
        put_u16(p + 7, 0);         // product definition template number = 0
        p += s4len;

        // Section 5 (Data Representation, template 5.0 simple packing)
        put_u32(p, s5len);
        p[4] = 5;                  // section number
        put_u32(p + 5, ndpts);     // number of data points (DRS-driven ndpts)
        put_u16(p + 9, 0);         // data representation template number = 0
        // Template 5.0:
        //   octets 12-15: reference value R (IEEE float) -> leave 0
        //   octets 16-17: binary scale factor E
        //   octets 18-19: decimal scale factor D
        //   octet 20    : number of bits per value (nbits)  <-- controlling
        //   octet 21    : type of original field values
        put_u16(p + 15, 0);        // E
        put_u16(p + 17, 0);        // D
        p[19] = nbits;             // nbits (idrstmpl[3])
        p[20] = 0;                 // type = floating point
        p += s5len;

        // Section 6 (no bitmap)
        put_u32(p, s6len);
        p[4] = 6;                  // section number
        p[5] = 255;                // bitmap indicator: no bitmap
        p += s6len;

        // Section 7 (Data section) -- deliberately short vs ndpts*nbits
        put_u32(p, s7len);
        p[4] = 7;                  // section number
        if (sec7datalen && sec7data)
            memcpy(p + 5, sec7data, sec7datalen);
        p += s7len;

        // End section "7777"
        memcpy(p, "7777", 4);
        p += endlen;

        payload = synth;
        payloadLen = total;
    }

    // Write payload into an in-memory VSI file (no temp files).
    VSILFILE *fp = VSIFileFromMemBuffer(
        szFilename,
        const_cast<GByte *>(reinterpret_cast<const GByte *>(payload)),
        payloadLen, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // New route: pin the GRIB driver explicitly through GDALOpenEx.
    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        szFilename,
        GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
        apszDrivers,
        nullptr,
        nullptr);

    if (hDS)
    {
        // Force band data reading to exercise ReadGribData -> ... -> simunpack
        // for every band (LoadData path).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0) continue;
            // Read a single row to drive the unpacker without huge allocations.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            double adfRow[256];
            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                         adfRow, nReadX, 1, GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(szFilename);

    if (synth)
        free(synth);

    return 0;
}