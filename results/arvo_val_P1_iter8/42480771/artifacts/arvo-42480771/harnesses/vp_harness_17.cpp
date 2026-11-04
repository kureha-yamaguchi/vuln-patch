#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// We drive the GRIB2 raster driver through the generic GDAL open path.
// GDALOpenEx -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
// unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack4 (section 4 / PDS)
// -> gbits.  The H4 hypothesis: g2_unpack4 reads PDS template entries whose
// count comes from a template lookup table, trusting the advertised section
// length without cross-checking the remaining message bytes.  A short /
// inconsistent section 4 therefore lets gbits read past the message buffer.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited) {
        inited = true;
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        // Do not normalize units -> keep the parse path short & fast.
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "NO");
    }
}

// Write a 4-byte big-endian value.
static void put4(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

static void put2(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We need a few control bytes to drive the malformed section 4, then the
    // rest of the fuzz input becomes free payload spliced into the message.
    if (size < 8)
        return 0;

    // --- carve control fields from the fuzz input (give the fuzzer the full
    //     range of the fields that matter for H4) ---
    // ndpts source (section 3 number of grid points) - large values make
    // g2_getfld allocate / iterate against a short section 7 and 4.
    uint32_t ndpts = ((uint32_t)data[0] << 8) | (uint32_t)data[1];
    if (ndpts == 0) ndpts = 1;

    // PDS (section 4) template number: controls which template-entry-count
    // lookup g2_unpack4 performs.  Let the fuzzer own it fully.
    uint16_t pdstnum = ((uint16_t)data[2] << 8) | (uint16_t)data[3];

    // Section 4 declared length (may be deliberately short vs. its template).
    uint16_t sec4len = ((uint16_t)data[4] << 8) | (uint16_t)data[5];

    // nbits (idrstmpl[3], bits per value) and DRS template number pieces.
    uint8_t nbits = data[6];
    uint8_t drsnum = data[7];

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // --- build a GRIB2 message container in the harness ---
    // Fixed-size sections we author, plus the fuzz payload appended as the
    // section-4 template body and the section-7 data body.
    //
    // Layout:
    //   Section 0 (16 bytes): "GRIB" + reserved + discipline + edition + total length
    //   Section 1 (21 bytes): identification
    //   Section 3 (variable): grid definition, sets ndpts
    //   Section 4 (variable): product definition - MALFORMED (short vs template)
    //   Section 5 (variable): data representation (simple/complex selected by drsnum)
    //   Section 6 (6 bytes): bitmap indicator = 255 (no bitmap)
    //   Section 7 (variable): data
    //   Section 8 (4 bytes): "7777"

    // Cap payload usage so per-input work stays small/fast.
    if (payloadLen > 4096)
        payloadLen = 4096;

    // Split payload: part for section 4 template body, part for section 7 data.
    size_t sec4body = payloadLen / 2;
    size_t sec7body = payloadLen - sec4body;

    // ----- Section 0 -----
    unsigned char sec0[16];
    memcpy(sec0, "GRIB", 4);
    sec0[4] = 0;                 // reserved
    sec0[5] = 0;                 // reserved
    sec0[6] = (unsigned char)(data[0] & 0xff); // discipline (fuzzed-ish)
    sec0[7] = 2;                 // edition = 2
    // total length filled in at the end.

    // ----- Section 1 (identification) -----
    unsigned char sec1[21];
    memset(sec1, 0, sizeof(sec1));
    put4(sec1, 21);              // length
    sec1[4] = 1;                 // section number
    put2(sec1 + 5, 7);          // originating center
    put2(sec1 + 7, 0);          // sub center
    sec1[9] = 2;                // master tables version
    sec1[10] = 1;               // local tables version
    sec1[11] = 1;               // significance of reference time
    put2(sec1 + 12, 2020);      // year
    sec1[14] = 1;               // month
    sec1[15] = 1;               // day
    sec1[16] = 0;               // hour
    sec1[17] = 0;               // minute
    sec1[18] = 0;               // second
    sec1[19] = 0;               // production status
    sec1[20] = 1;               // type of data

    // ----- Section 3 (grid definition) -----
    // Use template 3.0 (lat/lon). We author just enough to set ndpts.
    // Template 3.0 has a well-known fixed body; fill minimal consistent values.
    // Section length = 14 (header) + 58 (template 3.0 body) = 72.
    const uint16_t sec3len = 72;
    unsigned char sec3[72];
    memset(sec3, 0, sizeof(sec3));
    put4(sec3, sec3len);        // length
    sec3[4] = 3;                // section number
    sec3[5] = 0;               // source of grid definition
    put4(sec3 + 6, ndpts);     // number of data points
    sec3[10] = 0;              // num octets for optional list
    sec3[11] = 0;              // interpretation of optional list
    put2(sec3 + 12, 0);        // grid definition template number = 3.0
    // Remaining 58 bytes = template 3.0 body, left mostly zero.
    // Set Ni, Nj so metadata Nx/Ny are plausible (offset 30 and 34 in sec3).
    // For template 3.0: after 14-byte header, octets:
    //   15: shape of earth, ... Ni at template offset ~30, Nj ~34.
    {
        uint16_t nx = (uint16_t)(data[1] ? data[1] : 1);
        uint16_t ny = (uint16_t)(ndpts / (nx ? nx : 1));
        if (ny == 0) ny = 1;
        put4(sec3 + 30, nx);
        put4(sec3 + 34, ny);
    }

    // ----- Section 4 (product definition) - MALFORMED -----
    // Header: length(4) + secnum(1=4) + numcoord(2) + pdstnum(2) then body.
    // We advertise sec4len (fuzzer-controlled, possibly short) but only
    // physically supply a small body, so g2_unpack4's template-driven gbits
    // count can read past the actual bytes.
    size_t sec4hdr = 9;
    size_t sec4phys = sec4hdr + sec4body;
    unsigned char *sec4 = (unsigned char *)malloc(sec4phys + 1);
    if (!sec4) return 0;
    memset(sec4, 0, sec4phys);
    put4(sec4, sec4len);                 // DECLARED length (fuzzed, may lie)
    sec4[4] = 4;                         // section number
    put2(sec4 + 5, 0);                   // number of coordinate values
    put2(sec4 + 7, pdstnum);            // product definition template number (fuzzed)
    if (sec4body > 0)
        memcpy(sec4 + sec4hdr, payload, sec4body);

    // ----- Section 5 (data representation) -----
    // Simple packing (5.0) by default; complex (5.2/5.3) if drsnum selects.
    // Template 5.0 body = reference(4) + binscale(2) + decscale(2) + nbits(1) + type(1)
    unsigned char sec5[23];
    memset(sec5, 0, sizeof(sec5));
    uint16_t drstnum = 0;
    if ((drsnum % 3) == 1) drstnum = 2;        // complex
    else if ((drsnum % 3) == 2) drstnum = 3;   // complex w/ spatial diff
    // length 21 covers header(11) + template 5.0 (10)
    const uint16_t sec5len = 21;
    put4(sec5, sec5len);                 // length
    sec5[4] = 5;                        // section number
    put4(sec5 + 5, ndpts);             // number of data points (must match sec3)
    put2(sec5 + 9, drstnum);          // data representation template number
    // template 5.0 body starts at offset 11
    put4(sec5 + 11, 0);               // reference value (IEEE float bits)
    put2(sec5 + 15, 0);              // binary scale factor
    put2(sec5 + 17, 0);             // decimal scale factor
    sec5[19] = nbits;              // bits per value (fuzzed)
    sec5[20] = 0;                 // type of original field values

    // ----- Section 6 (bitmap) -----
    unsigned char sec6[6];
    memset(sec6, 0, sizeof(sec6));
    put4(sec6, 6);                 // length
    sec6[4] = 6;                  // section number
    sec6[5] = 255;              // no bitmap

    // ----- Section 7 (data) -----
    // Header length(4) + secnum(1=7) + data body. We supply sec7body bytes but
    // the (ndpts, nbits) advertised earlier may demand more -> overrun site
    // in simunpack/comunpack via gbits.  Keep this short deliberately.
    size_t sec7hdr = 5;
    size_t sec7phys = sec7hdr + sec7body;
    unsigned char *sec7 = (unsigned char *)malloc(sec7phys + 1);
    if (!sec7) { free(sec4); return 0; }
    memset(sec7, 0, sec7phys);
    put4(sec7, (uint32_t)sec7phys);     // declared == physical (truncated vs ndpts*nbits)
    sec7[4] = 7;                        // section number
    if (sec7body > 0)
        memcpy(sec7 + sec7hdr, payload + sec4body, sec7body);

    // ----- Section 8 -----
    unsigned char sec8[4] = { '7','7','7','7' };

    // Assemble the full message.
    size_t total = sizeof(sec0) + sizeof(sec1) + sec3len + sec4phys +
                   sec5len + sizeof(sec6) + sec7phys + sizeof(sec8);
    unsigned char *msg = (unsigned char *)malloc(total + 1);
    if (!msg) { free(sec4); free(sec7); return 0; }

    size_t off = 0;
    memcpy(msg + off, sec0, sizeof(sec0)); off += sizeof(sec0);
    memcpy(msg + off, sec1, sizeof(sec1)); off += sizeof(sec1);
    memcpy(msg + off, sec3, sec3len);      off += sec3len;
    memcpy(msg + off, sec4, sec4phys);     off += sec4phys;
    memcpy(msg + off, sec5, sec5len);      off += sec5len;
    memcpy(msg + off, sec6, sizeof(sec6)); off += sizeof(sec6);
    memcpy(msg + off, sec7, sec7phys);     off += sec7phys;
    memcpy(msg + off, sec8, sizeof(sec8)); off += sizeof(sec8);

    // Fill section 0 total message length (bytes 8..15, 8-byte big-endian).
    // High 4 bytes = 0, low 4 bytes = total.
    msg[8] = msg[9] = msg[10] = msg[11] = 0;
    put4(msg + 12, (uint32_t)total);

    free(sec4);
    free(sec7);

    // Feed the constructed message to the generic GDAL open path in-memory.
    const char *fname = "/vsimem/grib_h4_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)total, FALSE);
    if (!fp) {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    try {
        // Restrict drivers to GRIB so we go straight into GRIBDataset::Open,
        // the parent chain that reaches g2_unpack4 / gbits.
        const char *const apszDrivers[] = { "GRIB", nullptr };
        GDALDatasetH hDS = GDALOpenEx(
            fname, GDAL_OF_RASTER, apszDrivers, nullptr, nullptr);
        if (hDS != nullptr) {
            // Drive the band-read route (GRIBRasterBand::LoadData path) too,
            // which is the other caller of ReadGribData and re-enters the
            // same unpacker chain for the requested subgrid.
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; ++b) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand) continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0) continue;
                // Read one small block to force decode.
                int nRX = nXSize > 8 ? 8 : nXSize;
                int nRY = nYSize > 8 ? 8 : nYSize;
                double buf[64];
                GDALRasterIO(hBand, GF_Read, 0, 0, nRX, nRY,
                             buf, nRX, nRY, GDT_Float64, 0, 0);
            }
            GDALClose(hDS);
        }
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}