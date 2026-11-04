#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Helper: big-endian store
static void put_be(unsigned char *p, uint64_t v, int nbytes) {
    for (int i = nbytes - 1; i >= 0; --i) {
        p[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        initialized = true;
    }

    // Need enough fuzz bytes to fill the template / section-7 fields.
    if (size < 32)
        return 0;

    // We build a GRIB2 message with:
    //   Section 0 (16 bytes)
    //   Section 1 (Identification)
    //   Section 3 (Grid Definition, GDT 3.0) -> ndpts controlled by fuzzer
    //   Section 5 (Data Representation, DRT 5.2 or 5.3 complex packing)
    //   Section 7 (Data) -> short, fuzzer-controlled length
    //   Section 8 "7777"
    //
    // The DRS template entries (nbits = idrstmpl[3], group counts, etc.) and
    // the Section 7 payload length are carved directly from the fuzz bytes so
    // that comunpack / gbits see values that violate the buffer-length
    // assumption. We do NOT clamp them to safe values.

    size_t pos = 0;
    auto take8 = [&](uint8_t def) -> uint8_t {
        if (pos < size) return data[pos++];
        return def;
    };
    auto take16 = [&]() -> uint16_t {
        uint16_t v = (uint16_t)(take8(0)) << 8;
        v |= take8(0);
        return v;
    };
    auto take32 = [&]() -> uint32_t {
        uint32_t v = (uint32_t)take16() << 16;
        v |= take16();
        return v;
    };

    // --- carve controlling fields ---
    // idrsnum: pick 2 or 3 (complex / complex-spatial) from fuzz byte
    uint8_t drsSel = take8(2);
    uint16_t idrsnum = (drsSel & 1) ? 3 : 2;

    // ndpts: number of grid points (goes into Section 3 Nx*Ny and Section 5 numpts)
    uint32_t ndpts = take16();            // keep moderate so allocation succeeds
    if (ndpts == 0) ndpts = 1;

    // complex-packing template fields the fuzzer owns:
    uint8_t nbits      = take8(8);        // idrstmpl[3] bits per value
    uint8_t ngroups_hi = take8(0);        // part of NG (number of groups)
    uint8_t ngroups_lo = take8(4);
    uint32_t ngroups   = ((uint32_t)ngroups_hi << 8) | ngroups_lo;
    if (ngroups == 0) ngroups = 1;
    uint8_t refGroupWidths = take8(0);
    uint8_t nbitsGroupWidths = take8(8);
    uint32_t refGroupLengths = take16();
    uint8_t lenIncr = take8(1);
    uint32_t lastGroupLen = take16();
    uint8_t nbitsScaledGroupLen = take8(8);

    // Section 7 payload length (the SHORT buffer gbits overruns).
    uint8_t sec7Sel = take8(1);
    uint32_t sec7PayloadLen = (uint32_t)(sec7Sel % 16); // 0..15 bytes of data

    // Remaining fuzz bytes become the Section 7 payload (clamped to available).
    size_t remain = (pos < size) ? (size - pos) : 0;
    if (sec7PayloadLen > remain) sec7PayloadLen = (uint32_t)remain;

    // ---- Assemble the message ----
    unsigned char msg[512];
    memset(msg, 0, sizeof(msg));
    size_t off = 0;

    // Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1) + total len(8)
    memcpy(msg + off, "GRIB", 4);
    msg[off + 4] = 0; msg[off + 5] = 0;   // reserved
    msg[off + 6] = 0;                      // discipline
    msg[off + 7] = 2;                      // edition 2
    // total length filled at end (offset off+8, 8 bytes)
    size_t totalLenOff = off + 8;
    off += 16;

    // Section 1 (Identification): length(4) secnum(1=1) + 16 body bytes = 21
    {
        size_t s = off;
        put_be(msg + off, 21, 4); off += 4;
        msg[off++] = 1;                 // section number
        msg[off++] = 0; msg[off++] = 0; // centre
        msg[off++] = 0; msg[off++] = 0; // subcentre
        msg[off++] = 0;                 // master tables version
        msg[off++] = 0;                 // local tables version
        msg[off++] = 0;                 // significance of ref time
        msg[off++] = 0x07; msg[off++] = 0xde; // year 2014
        msg[off++] = 6;                 // month
        msg[off++] = 20;                // day
        msg[off++] = 6;                 // hour
        msg[off++] = 0;                 // minute
        msg[off++] = 0;                 // second
        msg[off++] = 0;                 // production status
        msg[off++] = 1;                 // type of data
        (void)s;
    }

    // Section 3 (Grid Definition): GDT 3.0 (lat/lon).
    // Layout: len(4) secnum(1=3) source(1) numpts(4) numoct(1) interp(1)
    //         gdtnum(2=0) + template body.
    {
        size_t s = off;
        size_t lenOff = off;
        off += 4;                       // length placeholder
        msg[off++] = 3;                 // section number
        msg[off++] = 0;                 // source of grid definition
        put_be(msg + off, ndpts, 4); off += 4; // number of data points (ndpts)
        msg[off++] = 0;                 // num octets for optional list
        msg[off++] = 0;                 // interpretation of optional list
        put_be(msg + off, 0, 2); off += 2; // GDT number = 0 (lat/lon)
        // GDT 3.0 template: 72 bytes. Fill with defaults, set Ni, Nj so Nx*Ny
        // relates to ndpts; the decoder uses Nx/Ny for raster size.
        unsigned char *tmpl = msg + off;
        memset(tmpl, 0, 72);
        // shape of earth = 6
        tmpl[0] = 6;
        // Ni (number along a parallel) at offset 30 (4 bytes), Nj at 34.
        put_be(tmpl + 30, (ndpts > 0 ? ndpts : 1), 4);
        put_be(tmpl + 34, 1, 4);
        off += 72;
        uint32_t sec3len = (uint32_t)(off - s);
        put_be(msg + lenOff, sec3len, 4);
        (void)s;
    }

    // Section 5 (Data Representation): DRT 5.2 / 5.3 (complex packing).
    // Layout: len(4) secnum(1=5) numpts(4) drtnum(2) + template body.
    {
        size_t s = off;
        size_t lenOff = off;
        off += 4;                       // length placeholder
        msg[off++] = 5;                 // section number
        put_be(msg + off, ndpts, 4); off += 4; // number of data points
        put_be(msg + off, idrsnum, 2); off += 2; // DRT number (2 or 3)

        // DRT 5.2 template fields (shared prefix with 5.3).
        // idrstmpl[0] : reference value (IEEE float, 4 bytes)
        put_be(msg + off, 0, 4); off += 4;        // [0] ref
        put_be(msg + off, 0, 2); off += 2;        // [1] binary scale factor
        put_be(msg + off, 0, 2); off += 2;        // [2] decimal scale factor
        msg[off++] = nbits;                       // [3] number of bits (nbits)
        msg[off++] = 0;                           // [4] type of original field
        msg[off++] = 0;                           // [5] group splitting method
        msg[off++] = 0;                           // [6] missing value management
        put_be(msg + off, 0, 4); off += 4;        // [7] primary missing value
        put_be(msg + off, 0, 4); off += 4;        // [8] secondary missing value
        put_be(msg + off, ngroups, 4); off += 4;  // [9] NG number of groups
        msg[off++] = refGroupWidths;              // [10] ref group widths
        msg[off++] = nbitsGroupWidths;            // [11] nbits group widths
        put_be(msg + off, refGroupLengths, 4); off += 4; // [12] ref group lengths
        msg[off++] = lenIncr;                     // [13] length increment
        put_be(msg + off, lastGroupLen, 4); off += 4;    // [14] true len last group
        msg[off++] = nbitsScaledGroupLen;         // [15] nbits scaled group lengths

        if (idrsnum == 3) {
            // DRT 5.3 extra fields: spatial differencing order + extra octets
            msg[off++] = 2;             // [16] order of spatial differencing
            msg[off++] = 1;             // [17] number of octets extra descriptors
        }

        uint32_t sec5len = (uint32_t)(off - s);
        put_be(msg + lenOff, sec5len, 4);
        (void)s;
    }

    // Section 6 (Bitmap): indicate no bitmap (ibmap=255). len(4) secnum(1=6) ind(1)
    {
        size_t lenOff = off;
        off += 4;
        msg[off++] = 6;      // section number
        msg[off++] = 255;    // no bitmap
        put_be(msg + lenOff, 6, 4);
    }

    // Section 7 (Data): len(4) secnum(1=7) + SHORT payload.
    {
        size_t s = off;
        size_t lenOff = off;
        off += 4;
        msg[off++] = 7;      // section number
        // splice fuzz bytes as the (short) packed payload
        for (uint32_t i = 0; i < sec7PayloadLen && off < sizeof(msg); ++i) {
            msg[off++] = data[pos + i];
        }
        uint32_t sec7len = (uint32_t)(off - s);
        put_be(msg + lenOff, sec7len, 4);
        (void)s;
    }

    // Section 8: "7777"
    if (off + 4 <= sizeof(msg)) {
        memcpy(msg + off, "7777", 4);
        off += 4;
    } else {
        return 0;
    }

    // Fill total message length (8 bytes at totalLenOff)
    put_be(msg + totalLenOff, (uint64_t)off, 8);

    // ---- Hand the assembled message to GDAL via an in-memory file ----
    const char *fname = "/vsimem/h2_comunpack.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), off, FALSE);
    if (!fp) return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Route in through the public open API, forcing the GRIB driver so the
    // complex-packing decode path (comunpack -> gbits) is exercised during
    // Open (first-band read).
    const char *drivers[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, drivers,
                                  nullptr, nullptr);

    if (hDS) {
        // Drive a NEW route the accepted harnesses do not take: query
        // metadata and iterate bands, which can trigger per-band LoadData
        // (re-entering the complex-packing decode for later subgrids).
        char **md = GDALGetMetadata(hDS, nullptr);
        (void)md;

        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            // Band-level metadata access (not called by accepted harnesses).
            const char *item = GDALGetMetadataItem(hBand, "GRIB_UNIT", nullptr);
            (void)item;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 && nXSize <= 256 && nYSize <= 256) {
                size_t n = (size_t)nXSize * (size_t)nYSize;
                double *buf = static_cast<double *>(
                    VSIMalloc(n * sizeof(double)));
                if (buf) {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, nYSize,
                                 buf, nXSize, nYSize, GDT_Float64, 0, 0);
                    VSIFree(buf);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}