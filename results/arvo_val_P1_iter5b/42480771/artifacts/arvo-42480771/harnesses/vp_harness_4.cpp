#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include "gdal.h"
#include "gdal_priv.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Helper: append a big-endian integer of nbytes to a buffer vector-like area.
static void put_be(unsigned char *p, uint64_t v, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; i--) {
        p[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // One-time init.
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Need some controlling bytes.
    if (size < 16)
        return 0;

    // Carve the controlling fields for the comunpack / gbits path (H3):
    //   DRT 5.2 or 5.3 (complex packing / spatial differencing).
    // We vary:
    //   idrsnum  : 2 or 3
    //   Nx, Ny   : grid point count (ndpts = Nx*Ny)
    //   nbits    : reference bit depth (idrstmpl[3])
    //   group width / nbits-for-group fields in the DRT 5.2 template
    //   section 7 length (short, so gbits over-reads)
    // These are given to libFuzzer in full range; no clamping.

    size_t off = 0;
    uint8_t selDrs = data[off++];
    const uint32_t idrsnum = (selDrs & 1) ? 3u : 2u; // DRT 5.2 or 5.3

    // Nx, Ny (16-bit each from fuzz bytes).
    uint32_t Nx = (uint32_t)data[off] << 8 | data[off + 1];
    off += 2;
    uint32_t Ny = (uint32_t)data[off] << 8 | data[off + 1];
    off += 2;
    if (Nx == 0) Nx = 1;
    if (Ny == 0) Ny = 1;

    // DRS template 5.2/5.3 fields owned by the fuzzer.
    uint8_t nbits         = data[off++]; // idrstmpl[3]  reference bit depth
    uint8_t ngroups_hi    = data[off++];
    uint8_t ngroups_lo    = data[off++];
    uint8_t grp_width_ref = data[off++]; // reference for group widths
    uint8_t grp_width_bits= data[off++]; // nbits for group widths
    uint8_t grp_len_ref_hi= data[off++];
    uint8_t grp_len_ref_lo= data[off++];
    uint8_t grp_len_bits  = data[off++]; // nbits for group lengths
    uint8_t spatial_order = data[off++]; // for DRT 5.3
    uint8_t spatial_octets= data[off++];

    uint32_t ngroups = ((uint32_t)ngroups_hi << 8) | ngroups_lo;

    // The remaining bytes become packed data payload for section 7 (kept short).
    const uint8_t *payload = data + off;
    size_t payloadLen = (off <= size) ? (size - off) : 0;
    // Keep section 7 data deliberately short to trigger the over-read.
    if (payloadLen > 64)
        payloadLen = 64;

    // --- Build a minimal GRIB2 message in memory ---
    // We lay out sections 0,1,3,4,5,7,8. (No section 2 or 6.)
    // Each section (except 0 and 8) begins with a 4-byte length and 1-byte
    // section number.

    // Allocate generously.
    size_t cap = 4096 + payloadLen;
    unsigned char *msg = (unsigned char *)malloc(cap);
    if (!msg)
        return 0;
    memset(msg, 0, cap);

    size_t pos = 0;

    // ----- Section 0 (Indicator Section), 16 bytes -----
    msg[pos++] = 'G';
    msg[pos++] = 'R';
    msg[pos++] = 'I';
    msg[pos++] = 'B';
    msg[pos++] = 0;      // reserved
    msg[pos++] = 0;      // reserved
    msg[pos++] = 0;      // discipline
    msg[pos++] = 2;      // edition number = 2
    size_t totalLenPos = pos; // 8-byte total length placeholder
    put_be(msg + pos, 0, 8);
    pos += 8;

    // ----- Section 1 (Identification Section) -----
    {
        size_t secStart = pos;
        put_be(msg + pos, 21, 4); // length = 21
        pos += 4;
        msg[pos++] = 1;           // section number
        put_be(msg + pos, 0, 2); pos += 2; // centre
        put_be(msg + pos, 0, 2); pos += 2; // subcentre
        msg[pos++] = 0;           // master tables version
        msg[pos++] = 0;           // local tables version
        msg[pos++] = 0;           // significance of ref time
        put_be(msg + pos, 2020, 2); pos += 2; // year
        msg[pos++] = 1;           // month
        msg[pos++] = 1;           // day
        msg[pos++] = 0;           // hour
        msg[pos++] = 0;           // minute
        msg[pos++] = 0;           // second
        msg[pos++] = 0;           // production status
        msg[pos++] = 0;           // type of data
        (void)secStart;
    }

    // ----- Section 3 (Grid Definition Section), template 3.0 (lat/lon) -----
    // Grid template 3.0 has 72 octets after the template number -> section
    // length 72 + 14 header-ish. We'll use the standard 72-byte 3.0 template.
    {
        // Section 3 standard length for template 3.0 = 72 octets total.
        const uint16_t gdtLen = 72;
        size_t secStart = pos;
        put_be(msg + pos, gdtLen, 4); pos += 4; // section length
        msg[pos++] = 3;                 // section number
        msg[pos++] = 0;                 // source of grid definition
        put_be(msg + pos, Nx * Ny, 4); pos += 4; // number of data points
        msg[pos++] = 0;                 // number of octets for optional list
        msg[pos++] = 0;                 // interpretation of optional list
        put_be(msg + pos, 0, 2); pos += 2; // grid definition template number = 0 (lat/lon)
        // Template 3.0 body (shape of earth, etc.)
        msg[pos++] = 6;                 // shape of earth
        msg[pos++] = 0;                 // scale factor of radius
        put_be(msg + pos, 0, 4); pos += 4; // scaled value of radius
        msg[pos++] = 0;                 // scale factor major
        put_be(msg + pos, 0, 4); pos += 4;
        msg[pos++] = 0;                 // scale factor minor
        put_be(msg + pos, 0, 4); pos += 4;
        put_be(msg + pos, Nx, 4); pos += 4; // Ni (Nx)
        put_be(msg + pos, Ny, 4); pos += 4; // Nj (Ny)
        put_be(msg + pos, 0, 4); pos += 4; // basic angle
        put_be(msg + pos, 0, 4); pos += 4; // subdivisions
        put_be(msg + pos, 0, 4); pos += 4; // La1
        put_be(msg + pos, 0, 4); pos += 4; // Lo1
        msg[pos++] = 0;                 // resolution and component flags
        put_be(msg + pos, 0, 4); pos += 4; // La2
        put_be(msg + pos, 0, 4); pos += 4; // Lo2
        put_be(msg + pos, 1, 4); pos += 4; // Di
        put_be(msg + pos, 1, 4); pos += 4; // Dj
        msg[pos++] = 0;                 // scanning mode
        // Pad to declared length if necessary.
        size_t written = pos - secStart;
        while (written < gdtLen && pos < cap) {
            msg[pos++] = 0;
            written++;
        }
    }

    // ----- Section 4 (Product Definition Section), template 4.0 -----
    {
        const uint16_t pdtLen = 34; // template 4.0 fits in 34 octets
        size_t secStart = pos;
        put_be(msg + pos, pdtLen, 4); pos += 4;
        msg[pos++] = 4;                 // section number
        put_be(msg + pos, 0, 2); pos += 2; // number of coordinate values
        put_be(msg + pos, 0, 2); pos += 2; // product definition template number = 0
        // template 4.0 body
        msg[pos++] = 0;                 // parameter category
        msg[pos++] = 0;                 // parameter number
        msg[pos++] = 0;                 // type of generating process
        msg[pos++] = 0;                 // background generating process
        msg[pos++] = 0;                 // analysis/forecast process id
        put_be(msg + pos, 0, 2); pos += 2; // hours of obs cutoff
        msg[pos++] = 0;                 // minutes of obs cutoff
        msg[pos++] = 1;                 // indicator of unit of time range
        put_be(msg + pos, 0, 4); pos += 4; // forecast time
        msg[pos++] = 1;                 // type of first fixed surface
        msg[pos++] = 0;                 // scale factor first surface
        put_be(msg + pos, 0, 4); pos += 4; // scaled value first surface
        msg[pos++] = 255;               // type of second fixed surface
        msg[pos++] = 0;                 // scale factor second surface
        put_be(msg + pos, 0, 4); pos += 4; // scaled value second surface
        size_t written = pos - secStart;
        while (written < pdtLen && pos < cap) {
            msg[pos++] = 0;
            written++;
        }
    }

    // ----- Section 5 (Data Representation Section), template 5.2 or 5.3 -----
    {
        // DRT 5.2 template has 47 octets of body; 5.3 adds 2 more.
        // We allocate a comfortable length and write what comunpack reads.
        uint16_t drtLen = (idrsnum == 3) ? 49 : 47;
        uint16_t secLen = (uint16_t)(11 + drtLen); // 4 len +1 num +4 ndpts +2 tmpl# + body
        // Actually: 4(len)+1(num)+4(ndpts)+2(tmplnum)+body(drtLen)
        secLen = (uint16_t)(4 + 1 + 4 + 2 + drtLen);
        size_t secStart = pos;
        put_be(msg + pos, secLen, 4); pos += 4;
        msg[pos++] = 5;                         // section number
        put_be(msg + pos, Nx * Ny, 4); pos += 4; // number of data points (ndpts)
        put_be(msg + pos, idrsnum, 2); pos += 2; // data representation template number

        // Template body for DRT 5.2 (complex packing):
        // octet 12-15 reference value (float, IEEE)
        put_be(msg + pos, 0, 4); pos += 4;      // reference value R
        put_be(msg + pos, 0, 2); pos += 2;      // binary scale factor E
        put_be(msg + pos, 0, 2); pos += 2;      // decimal scale factor D
        msg[pos++] = nbits;                      // number of bits (idrstmpl[3])
        msg[pos++] = 0;                          // type of original field values
        msg[pos++] = 0;                          // group splitting method
        msg[pos++] = 0;                          // missing value management
        put_be(msg + pos, 0, 4); pos += 4;       // primary missing value
        put_be(msg + pos, 0, 4); pos += 4;       // secondary missing value
        put_be(msg + pos, ngroups, 4); pos += 4; // NG number of groups
        msg[pos++] = grp_width_ref;              // reference for group widths
        msg[pos++] = grp_width_bits;             // nbits for group widths
        put_be(msg + pos, ((uint32_t)grp_len_ref_hi << 8) | grp_len_ref_lo, 4);
        pos += 4;                                // reference for group lengths
        msg[pos++] = spatial_octets ? spatial_octets : 1; // length increment
        put_be(msg + pos, 0, 4); pos += 4;       // true length of last group
        msg[pos++] = grp_len_bits;               // nbits for group lengths

        if (idrsnum == 3) {
            msg[pos++] = spatial_order ? spatial_order : 1; // order of spatial differencing
            msg[pos++] = spatial_octets ? spatial_octets : 1; // octets required for extra descriptors
        }

        // Pad to declared body length if needed.
        size_t written = pos - secStart;
        while (written < secLen && pos < cap) {
            msg[pos++] = 0;
            written++;
        }
    }

    // ----- Section 7 (Data Section) — deliberately SHORT -----
    {
        uint32_t sec7Len = (uint32_t)(5 + payloadLen);
        if (pos + sec7Len + 8 >= cap) {
            free(msg);
            return 0;
        }
        put_be(msg + pos, sec7Len, 4); pos += 4;
        msg[pos++] = 7;                         // section number
        if (payloadLen) {
            memcpy(msg + pos, payload, payloadLen);
            pos += payloadLen;
        }
    }

    // ----- Section 8 (End Section) -----
    if (pos + 4 <= cap) {
        msg[pos++] = '7';
        msg[pos++] = '7';
        msg[pos++] = '7';
        msg[pos++] = '7';
    }

    // Fill in total message length in section 0.
    put_be(msg + totalLenPos, pos, 8);

    // --- Feed through the GRIB driver via the public GDAL open API ---
    const char *fname = "/vsimem/h3_comunpack.grib2";
    VSIFCloseL(VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)pos,
        /* bTakeOwnership = */ TRUE));

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, apszDrivers,
                                  nullptr, nullptr);
    if (hDS) {
        // Force the band read, which pulls data through ReadGrib2Record ->
        // g2_getfld -> g2_unpack7 -> comunpack -> gbits.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; b++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Read a single pixel to trigger decoding.
            double v = 0.0;
            GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, &v, 1, 1,
                         GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);

    return 0;
}