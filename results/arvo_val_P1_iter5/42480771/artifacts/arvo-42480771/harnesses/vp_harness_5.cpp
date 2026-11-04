#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/gribtest"
#define MEM_FILENAME2 "/vsimem/gribtest_variant"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Try to open an in-memory blob through the public GDAL raster API,
// driving GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
// g2_getfld -> g2_unpack7 -> {simunpack,pngunpack,...} -> gbits.
static void OpenBlob(const char *filename, const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        filename, reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        static_cast<vsi_l_offset>(len), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpenEx(filename, GDAL_OF_RASTER, nullptr, nullptr,
                                  nullptr);
    if (hDS)
        GDALClose(hDS);
    CPLPopErrorHandler();

    VSIUnlink(filename);
}

// --- small helpers to build a GRIB2 container variant for H2 (PNG packing) ---

static void put_u16(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

// Build a GRIB2 message with Section 5 DRS template 40 (PNG), a large grid in
// Section 3, and Section 7 carrying fuzzer-controlled bytes.  This routes
// g2_unpack7 into pngunpack (idrsnum==40), which calls gbits over the decoded
// buffer using ndpts/nbits derived from the template.
static void BuildAndRunPngVariant(const uint8_t *data, size_t size)
{
    // Need some fuzz bytes to steer the controlling fields.
    if (size < 16)
        return;

    // Carve controlling fields from the fuzz input (full range, no clamping).
    uint32_t Nx     = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t Ny     = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                      ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint8_t  nbits  = data[8];                 // bits per value (idrstmpl[3])
    uint8_t  tmpl   = (data[9] & 1) ? 41 : 40; // DRS template 40 or 41 (PNG)
    uint8_t  scan   = data[10];
    uint8_t  gdtNum = data[11];                // grid definition template no.

    // The PNG payload comes from the remainder of the fuzz bytes.
    const uint8_t *pngPayload = data + 12;
    size_t pngLen = size - 12;

    // ---- Assemble sections ----
    // Section 0 (16 bytes): "GRIB", reserved(2), discipline(1), edition(1=2),
    //                       total length(8).
    // Section 1 (21 bytes).
    // Section 3 (72 bytes, GDT 3.0 lat/lon).
    // Section 5 (23 bytes, DRS template 5.40/5.41 PNG).
    // Section 7 (5-byte header + PNG payload).
    // Section 8: "7777".

    const uint32_t sec1Len = 21;
    const uint32_t sec3Len = 72;
    const uint32_t sec5Len = 23;
    const uint32_t sec7Len = 5 + (uint32_t)pngLen;

    uint32_t total = 16 + sec1Len + sec3Len + sec5Len + sec7Len + 4;

    unsigned char *msg = (unsigned char *)malloc(total);
    if (!msg)
        return;
    memset(msg, 0, total);

    unsigned char *p = msg;

    // Section 0
    memcpy(p, "GRIB", 4);
    p[4] = 0;         // reserved
    p[5] = 0;
    p[6] = 0;         // discipline
    p[7] = 2;         // edition 2
    put_u32(p + 8, 0);
    put_u32(p + 12, total);
    p += 16;

    // Section 1 (Identification)
    put_u32(p, sec1Len);
    p[4] = 1;         // section number
    // originating centre etc. left zero; reference time
    put_u16(p + 12, 2020);
    p[14] = 1;        // month
    p[15] = 1;        // day
    p += sec1Len;

    // Section 3 (Grid Definition), GDT 3.0
    put_u32(p, sec3Len);
    p[4] = 3;                 // section number
    p[5] = 0;                 // source of grid definition
    put_u32(p + 6, Nx * Ny);  // number of data points (controls ndpts)
    p[10] = 0;                // number of octets for optional list
    p[11] = 0;                // interpretation of list
    put_u16(p + 12, gdtNum);  // grid definition template number
    // GDT 3.0 body starts at offset 14.
    // shape of earth
    p[14] = 6;
    // Nx at offset 30, Ny at offset 34 (per GDT 3.0 layout used by degrib)
    put_u32(p + 30, Nx);
    put_u32(p + 34, Ny);
    // scanning mode near end
    p[71] = scan;
    p += sec3Len;

    // Section 5 (Data Representation), DRS template 5.40/5.41 (PNG)
    put_u32(p, sec5Len);
    p[4] = 5;                     // section number
    put_u32(p + 5, Nx * Ny);      // number of data points (ndpts)
    put_u16(p + 9, tmpl);         // data representation template number
    // DRT 5.40 body:
    //  11-14 reference value (IEEE float) ; left zero
    put_u16(p + 15, 0);           // binary scale factor E
    put_u16(p + 17, 0);           // decimal scale factor D
    p[19] = nbits;                // number of bits (idrstmpl[3])
    p[20] = 0;                    // type of original field values
    p[21] = 0;                    // type of compression
    p[22] = 0;                    // target compression ratio
    p += sec5Len;

    // Section 7 (Data)
    put_u32(p, sec7Len);
    p[4] = 7;                     // section number
    if (pngLen)
        memcpy(p + 5, pngPayload, pngLen);
    p += sec7Len;

    // Section 8 (End)
    memcpy(p, "7777", 4);
    p += 4;

    OpenBlob(MEM_FILENAME2, msg, total);

    free(msg);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ANCHOR: feed the raw fuzz bytes to the GRIB driver exactly as the
    // reference harness does (no prefix consumed, no re-encoding).  This keeps
    // the recorded PoC valid and reproduces the simunpack->gbits path.
    OpenBlob(MEM_FILENAME, data, size);

    // EXPLORE (H2): build a PNG-packed (DRS 5.40/5.41) variant so g2_unpack7
    // routes into pngunpack, exercising the same unchecked ndpts/nbits -> gbits
    // over-read on a different branch.  Controlling fields come from the fuzz
    // input and are given their full range.
    BuildAndRunPngVariant(data, size);

    return 0;
}