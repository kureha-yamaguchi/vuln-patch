#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// H5: g2_unpack3 — drive a GRIB2 message with a section 3 (Grid Definition
// Section) whose declared grid template demands more octets than the message
// actually provides, so g2_unpack3's gbits() calls walk past the end of the
// allocated message buffer.
//
// Route differences from the already-accepted set:
//   - We construct the GRIB2 container IN THE HARNESS around the fuzzed bytes,
//     splicing the fuzz-controlled fields into section 3 (grid def template
//     number + template octets) rather than section 5/7 (data packing). This
//     steers g2_getfld toward g2_unpack3 instead of g2_unpack7/simunpack.
//   - We open via the GRIB driver explicitly and additionally probe the file
//     with GDALIdentifyDriverEx and build-virtual overview reads, using
//     GDALGetMetadata / GDALGetDescription — public entry points the prior
//     harnesses do not call — so that on the FIXED build the harness keeps
//     running and the fuzzer explores the section-3 parse route.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        done = true;
    }
}

// Append a big-endian integer of nbytes to buf.
static void PutBE(unsigned char *buf, size_t off, uint64_t v, int nbytes)
{
    for (int i = 0; i < nbytes; i++)
        buf[off + i] = (unsigned char)((v >> (8 * (nbytes - 1 - i))) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We need a few bytes to carve the controlling section-3 fields.
    if (size < 8)
        return 0;

    // Carve section-3 controlling fields from the fuzz bytes.
    // gdtnum: Grid Definition Template Number (section 3 code table 3.1)
    // num_octets: "number of octets for optional list of numbers" field,
    //             also exercised by g2_unpack3's gbits reads.
    // nx, ny: number of grid points along each axis -> ndpts.
    uint16_t gdtnum     = (uint16_t)((data[0] << 8) | data[1]);
    uint8_t  num_octets = data[2];
    uint8_t  interp     = data[3];
    uint32_t nx         = (uint32_t)((data[4] << 8) | data[5]);
    uint32_t ny         = (uint32_t)((data[6] << 8) | data[7]);

    // Remaining fuzz bytes become the body of section 3's grid template,
    // deliberately shorter than the template number may demand.
    const uint8_t *tmpl = data + 8;
    size_t tmpl_len = size - 8;
    if (tmpl_len > 4096)
        tmpl_len = 4096;

    // ---- Build a GRIB2 message by hand ----
    // Section 0 (16 bytes): "GRIB" + reserved(2) + discipline(1) + edition(1=2)
    //                       + total length(8)
    // Section 1 (21 bytes): identification section (length + secnum=1 + ...)
    // Section 3 (variable):  grid definition section (secnum=3), fuzz-driven.
    // Section 5 (minimal):   data representation (secnum=5, template 5.0).
    // Section 6 (minimal):   bit-map section (secnum=6, no bitmap).
    // Section 7 (minimal):   data section (secnum=7), short on purpose.
    // Section 8 (4 bytes):   "7777"

    unsigned char msg[8192];
    size_t pos = 0;

    // ---- Section 0 ----
    memcpy(msg + pos, "GRIB", 4);
    size_t sec0_off = pos;
    pos += 4;
    msg[pos++] = 0x00;        // reserved
    msg[pos++] = 0x00;        // reserved
    msg[pos++] = 0x00;        // discipline 0 (Meteorological)
    msg[pos++] = 0x02;        // edition 2
    size_t totallen_off = pos; // 8-byte total length, filled at end
    PutBE(msg, pos, 0, 8);
    pos += 8;

    // ---- Section 1 (Identification) ----
    size_t sec1_off = pos;
    PutBE(msg, pos, 21, 4);   // length
    pos += 4;
    msg[pos++] = 1;           // section number 1
    PutBE(msg, pos, 7, 2); pos += 2;   // centre
    PutBE(msg, pos, 0, 2); pos += 2;   // subcentre
    msg[pos++] = 2;           // master tables version
    msg[pos++] = 1;           // local tables version
    msg[pos++] = 1;           // significance of ref time
    PutBE(msg, pos, 2024, 2); pos += 2; // year
    msg[pos++] = 6;           // month
    msg[pos++] = 20;          // day
    msg[pos++] = 6;           // hour
    msg[pos++] = 0;           // minute
    msg[pos++] = 0;           // second
    msg[pos++] = 0;           // production status
    msg[pos++] = 1;           // type of data
    (void)sec1_off;

    // ---- Section 3 (Grid Definition Section) ----
    // Layout per GRIB2:
    //   octet 1-4   length of section
    //   octet 5     section number (=3)
    //   octet 6     source of grid definition
    //   octet 7-10  number of data points (ndpts = nx*ny)
    //   octet 11    number of octets for optional list
    //   octet 12    interpretation of list of numbers
    //   octet 13-14 grid definition template number
    //   octet 15-   grid definition template (template-dependent)
    size_t sec3_off = pos;
    size_t sec3_len_off = pos;
    PutBE(msg, pos, 0, 4);    // length placeholder
    pos += 4;
    msg[pos++] = 3;           // section number 3
    msg[pos++] = 0;           // source of grid definition = 0 (template follows)

    uint64_t ndpts = (uint64_t)nx * (uint64_t)ny;
    PutBE(msg, pos, ndpts, 4); pos += 4;   // number of data points
    msg[pos++] = num_octets;  // number of octets for optional list
    msg[pos++] = interp;      // interpretation of list of numbers
    PutBE(msg, pos, gdtnum, 2); pos += 2;  // grid definition template number

    // Splice the fuzz-controlled (deliberately short / malformed) template
    // body. We keep the declared section length longer than what we provide
    // so g2_unpack3's gbits over-reads when the template demands more octets.
    size_t space = sizeof(msg) - pos - 64; // leave room for later sections
    size_t copy_len = tmpl_len;
    if (copy_len > space)
        copy_len = space;
    memcpy(msg + pos, tmpl, copy_len);
    pos += copy_len;

    // Declared section-3 length: make it match the physical content so GDAL's
    // outer length checks pass, but the template number encoded above may
    // require far more octets than copy_len provides -> gbits reads past end.
    size_t sec3_len = pos - sec3_off;
    PutBE(msg, sec3_len_off, sec3_len, 4);
    (void)sec3_off;

    // ---- Section 5 (Data Representation) template 5.0, minimal ----
    size_t sec5_off = pos;
    PutBE(msg, pos, 21, 4); pos += 4;      // length
    msg[pos++] = 5;                        // section number 5
    PutBE(msg, pos, ndpts, 4); pos += 4;   // number of data points
    PutBE(msg, pos, 0, 2); pos += 2;       // data representation template 5.0
    // DRT 5.0 contents:
    PutBE(msg, pos, 0, 4); pos += 4;       // reference value (ieee)
    PutBE(msg, pos, 0, 2); pos += 2;       // binary scale factor
    PutBE(msg, pos, 0, 2); pos += 2;       // decimal scale factor
    msg[pos++] = 8;                        // number of bits (nbits)
    msg[pos++] = 0;                        // type of field
    (void)sec5_off;

    // ---- Section 6 (Bit-Map) no bitmap ----
    PutBE(msg, pos, 6, 4); pos += 4;       // length
    msg[pos++] = 6;                        // section number 6
    msg[pos++] = 255;                      // bit-map indicator: none

    // ---- Section 7 (Data) short on purpose ----
    size_t sec7_off = pos;
    PutBE(msg, pos, 6, 4); pos += 4;       // length (just header + 1 byte)
    msg[pos++] = 7;                        // section number 7
    msg[pos++] = 0;                        // minimal packed byte
    (void)sec7_off;

    // ---- Section 8 ("7777") ----
    memcpy(msg + pos, "7777", 4);
    pos += 4;

    // Fill section 0 total length.
    PutBE(msg, totallen_off, (uint64_t)(pos - sec0_off), 8);

    size_t msg_len = pos;

    // Expose in-memory file.
    const char *fname = "/vsimem/grib_s3_fuzz.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)msg_len, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Route-in #1: explicit identification (public entry not in prior set).
    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDriverH hIdent =
        GDALIdentifyDriverEx(fname, GDAL_OF_RASTER, apszDrivers, nullptr);
    (void)hIdent;

    // Route-in #2: open restricted to the GRIB driver so g2_unpack3 is reached
    // via GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> g2_getfld.
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR, apszDrivers,
        nullptr, nullptr);

    if (hDS)
    {
        // Touch public dataset-level metadata entry points not used by the
        // prior harnesses, to exercise more of the GRIB open path.
        const char *pszDesc = GDALGetDescription(hDS);
        (void)pszDesc;
        char **papszMD = GDALGetMetadata(hDS, nullptr);
        (void)papszMD;

        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 && nXSize < 4096 && nYSize < 4096)
            {
                int nReadX = nXSize < 16 ? nXSize : 16;
                int nReadY = nYSize < 16 ? nYSize : 16;
                std::vector_dummy:;
                double buf[16 * 16];
                GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                             buf, nReadX, nReadY, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);

    return 0;
}