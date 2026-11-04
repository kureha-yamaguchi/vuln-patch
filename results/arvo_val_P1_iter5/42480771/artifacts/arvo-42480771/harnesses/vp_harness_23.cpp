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
    GDALAllRegister();
    return 0;
}

// Open a memory blob through GDALOpen, consuming all GRIB sub-bands/overviews
// so that both GRIBDataset::Open's first-band probe AND LoadData paths run.
static void OpenBlob(const char* name, const uint8_t* buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        name, reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(name, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            // Force a RasterIO read -> GRIBRasterBand::LoadData -> ReadGribData
            int rx = nXSize > 0 ? (nXSize < 8 ? nXSize : 8) : 1;
            int ry = nYSize > 0 ? (nYSize < 8 ? nYSize : 8) : 1;
            size_t cnt = static_cast<size_t>(rx) * static_cast<size_t>(ry);
            double* tmp = static_cast<double*>(
                CPLMalloc(cnt * sizeof(double)));
            GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                         tmp, rx, ry, GDT_Float64, 0, 0);
            CPLFree(tmp);
        }
        GDALClose(hDS);
    }
    VSIUnlink(name);
}

static void put_u32be(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void put_u16be(uint8_t* p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- ANCHOR: feed the PoC bytes verbatim, exactly like the reference
    // harness does (whole buffer, no length prefix, no re-encoding). This is
    // what makes the recorded 179-byte PoC a valid crashing seed and drives
    // GDALOpen -> GRIBDataset::Open -> ReadGrib2Record -> g2_getfld ->
    // g2_unpack7 -> simunpack -> gbits.
    OpenBlob("/vsimem/grib_anchor", data, size);

    // ---- EXPLORE (H2: pngunpack): build a GRIB2 edition-2 container whose
    // Section 5 uses DRS Template 5.40 (PNG packing, idrsnum==40), with a
    // large ndpts and a controlled nbits, and a tiny Section 7 payload. This
    // routes g2_unpack7 into pngunpack, which calls gbits over the decoded
    // buffer using ndpts/nbits from the template -- the same unchecked-count
    // assumption as simunpack, on a different branch.
    //
    // The fuzzer controls: grid Nx/Ny (-> ndpts) and nbits via the first
    // bytes of the mutated input. We deliberately do NOT clamp them.
    if (size >= 12)
    {
        uint32_t nx = ((uint32_t)data[0] << 8) | data[1];
        uint32_t ny = ((uint32_t)data[2] << 8) | data[3];
        uint8_t  nbits = data[4];
        // Keep sizes in a range that still allocates but leaves Section 7 tiny.
        if (nx == 0) nx = 1;
        if (ny == 0) ny = 1;
        nx &= 0xFFFF;
        ny &= 0xFFFF;

        // Section 7 PNG-ish payload taken from the remaining fuzz bytes.
        const uint8_t* pngsrc = data + 5;
        size_t pnglen = size - 5;
        if (pnglen > 64) pnglen = 64;

        // Compute section sizes.
        // Sec0:16, Sec1:21, Sec3 (template 3.0 => 72 bytes), Sec5 (template
        // 5.40 => 23 bytes), Sec7 variable, Sec8:4.
        const uint32_t sec0len = 16;
        const uint32_t sec1len = 21;
        const uint32_t sec3len = 72;
        const uint32_t sec5len = 23;
        const uint32_t sec7len = (uint32_t)(5 + pnglen);
        const uint32_t sec8len = 4;
        const uint32_t total = sec0len + sec1len + sec3len + sec5len +
                               sec7len + sec8len;

        uint8_t* msg = static_cast<uint8_t*>(CPLMalloc(total));
        memset(msg, 0, total);
        uint32_t off = 0;

        // ---- Section 0 ----
        memcpy(msg + off, "GRIB", 4);
        msg[off + 6] = 0;      // reserved
        msg[off + 7] = 0;      // discipline
        msg[off + 8] = 2;      // GRIB edition number
        put_u32be(msg + off + 8 + 4 - 4, 0); // placeholder
        // total length is 8-byte field at offset 8..15 (big-endian 64-bit).
        // High 4 bytes zero, low 4 bytes = total.
        put_u32be(msg + off + 8, 0);
        put_u32be(msg + off + 12, total);
        off += sec0len;

        // ---- Section 1 (Identification) length 21, section num 1 ----
        put_u32be(msg + off + 0, sec1len);
        msg[off + 4] = 1;      // section number
        off += sec1len;

        // ---- Section 3 (Grid Definition), template 3.0 ----
        put_u32be(msg + off + 0, sec3len);
        msg[off + 4] = 3;                 // section number
        msg[off + 5] = 0;                 // source of grid def
        put_u32be(msg + off + 6, nx * ny);// number of data points (ndpts)
        msg[off + 10] = 0;                // num octets for optional list
        msg[off + 11] = 0;                // interpretation
        put_u16be(msg + off + 12, 0);     // Grid Def Template Number 3.0
        // Template 3.0 fields: shape of earth etc. Nx at offset 30, Ny at 34.
        put_u32be(msg + off + 30, nx);
        put_u32be(msg + off + 34, ny);
        off += sec3len;

        // ---- Section 5 (Data Representation), template 5.40 (PNG) ----
        put_u32be(msg + off + 0, sec5len);
        msg[off + 4] = 5;                 // section number
        put_u32be(msg + off + 5, nx * ny);// number of data points (ndpts)
        put_u16be(msg + off + 9, 40);     // DRS Template Number 5.40 (PNG)
        // Template 5.40 fields (same layout as 5.0 head):
        // 12-15 reference value (float)
        put_u32be(msg + off + 11, 0);
        // 16-17 binary scale factor
        put_u16be(msg + off + 15, 0);
        // 18-19 decimal scale factor
        put_u16be(msg + off + 17, 0);
        // 20 number of bits (nbits) -> idrstmpl[3]
        msg[off + 19] = nbits;
        // 21 type of original field values
        msg[off + 20] = 0;
        // 22 type of compression
        msg[off + 21] = 0;
        off += sec5len;

        // ---- Section 7 (Data) ----
        put_u32be(msg + off + 0, sec7len);
        msg[off + 4] = 7;                 // section number
        if (pnglen > 0)
            memcpy(msg + off + 5, pngsrc, pnglen);
        off += sec7len;

        // ---- Section 8 (End) "7777" ----
        memcpy(msg + off, "7777", 4);
        off += sec8len;

        OpenBlob("/vsimem/grib_png", msg, total);
        CPLFree(msg);
    }

    CPLPopErrorHandler();
    return 0;
}