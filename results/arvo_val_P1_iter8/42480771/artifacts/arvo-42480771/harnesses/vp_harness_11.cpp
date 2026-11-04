#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Helper: append a big-endian integer of given width to a byte vector.
static void put_be(std::vector<uint8_t> &v, uint64_t val, int nbytes) {
    for (int i = nbytes - 1; i >= 0; --i)
        v.push_back(static_cast<uint8_t>((val >> (8 * i)) & 0xFF));
}

static void ensure_registered() {
    static bool done = false;
    if (!done) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_registered();

    // We need some controlling bytes carved out of the fuzz input:
    //   drsnum   -> 2 or 3 (complex packing), selects comunpack
    //   nbits    -> idrstmpl[3], bits per value
    //   Nx, Ny   -> grid point count (ndpts = Nx*Ny), from section 3
    //   sec7len  -> actual section-7 payload byte count (may be < ndpts*nbits/8)
    // The remainder of the fuzz input is spliced in as section-7 payload and
    // as the complex-packing DRS template tail, so libFuzzer can mutate it.
    if (size < 12)
        return 0;

    size_t off = 0;
    uint8_t  drsSel   = data[off++];               // choose template 5.2 or 5.3
    uint8_t  nbits     = data[off++];              // bits per value (0..255)
    uint16_t Nx        = (uint16_t)((data[off] << 8) | data[off + 1]); off += 2;
    uint16_t Ny        = (uint16_t)((data[off] << 8) | data[off + 1]); off += 2;
    uint16_t sec7len   = (uint16_t)((data[off] << 8) | data[off + 1]); off += 2;

    // The rest is payload the fuzzer owns.
    const uint8_t *payload = data + off;
    size_t payloadLen = size - off;

    g2_int drsnum_dummy; (void)drsnum_dummy; // placeholder, see below
    (void)drsnum_dummy;

    uint32_t drsnum = (drsSel & 1) ? 3 : 2; // 5.2 or 5.3 -> complex packing

    // ---- Build the GRIB2 message in memory ----
    std::vector<uint8_t> msg;

    // Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1) + totlen(8)
    // We'll fill total length at the end.
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0x00); msg.push_back(0x00); // reserved
    msg.push_back(0x00);                      // discipline 0 (meteorological)
    msg.push_back(0x02);                      // edition 2
    size_t totlenPos = msg.size();
    put_be(msg, 0, 8);                        // placeholder total length

    // Section 1 (Identification): length(4) secnum(1=1) + 16 octets body = 21 octets
    {
        std::vector<uint8_t> s1;
        put_be(s1, 21, 4);     // length
        s1.push_back(1);       // section number
        put_be(s1, 7, 2);      // originating centre
        put_be(s1, 0, 2);      // sub-centre
        s1.push_back(2);       // master tables version
        s1.push_back(0);       // local tables version
        s1.push_back(1);       // significance of reference time
        put_be(s1, 2023, 2);   // year
        s1.push_back(6);       // month
        s1.push_back(20);      // day
        s1.push_back(6);       // hour
        s1.push_back(0);       // minute
        s1.push_back(0);       // second
        s1.push_back(0);       // production status
        s1.push_back(1);       // type of data
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // Section 3 (Grid Definition): we use template 3.0 (lat/lon) with Nx/Ny.
    // Format: length(4) secnum(1=3) source(1) numpts(4) octet(1) interp(1)
    //         gdtnum(2) + grid definition template entries.
    // Template 3.0 has Nx at octet 31 (bytes 30..33) and Ny at octet 35.
    {
        std::vector<uint8_t> s3;
        // We'll pad to a fully-sized template 3.0 (72 octets total is typical).
        uint32_t ndpts = (uint32_t)Nx * (uint32_t)Ny;
        // Build body then fix length.
        s3.push_back(3);           // section number
        s3.push_back(0);           // source of grid definition
        put_be(s3, ndpts, 4);      // number of data points
        s3.push_back(0);           // number of octets for optional list
        s3.push_back(0);           // interpretation of optional list
        put_be(s3, 0, 2);          // grid definition template number = 0 (lat/lon)
        // Template 3.0 body. Fill minimal fields; place Nx, Ny at their slots.
        // shape of earth (1) + scale factors / radius ... we just emit a
        // fixed-size filler and overwrite the Nx/Ny positions.
        // Template 3.0 data octets (after the 2-byte template number) :
        //   octet 15 shape(1)
        //   16 scale factor radius(1)
        //   17-20 scaled radius(4)
        //   21 scale factor major(1)
        //   22-25 scaled major(4)
        //   26 scale factor minor(1)
        //   27-30 scaled minor(4)
        //   31-34 Ni (Nx)
        //   35-38 Nj (Ny)
        // We emit 58 bytes of template body to cover through Nj.
        size_t tmplStart = s3.size();
        for (int i = 0; i < 58; ++i) s3.push_back(0);
        // shape of earth = 6 (spherical, radius 6371229)
        s3[tmplStart + 0] = 6;
        // Ni at template octet offset 16 (0-based) within the body:
        // Body indexing: idx0=shape(oct15). Ni begins at oct31 => idx 16.
        auto putbe_at = [&](std::vector<uint8_t> &v, size_t idx, uint32_t val) {
            v[idx + 0] = (val >> 24) & 0xFF;
            v[idx + 1] = (val >> 16) & 0xFF;
            v[idx + 2] = (val >> 8) & 0xFF;
            v[idx + 3] = (val) & 0xFF;
        };
        putbe_at(s3, tmplStart + 16, Nx);
        putbe_at(s3, tmplStart + 20, Ny);

        uint32_t s3len = (uint32_t)(s3.size() + 4);
        std::vector<uint8_t> hdr;
        put_be(hdr, s3len, 4);
        msg.insert(msg.end(), hdr.begin(), hdr.end());
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // Section 4 (Product Definition): length(4) secnum(1=4) numcoord(2)
    //   pdtnum(2) + minimal PDT 4.0 body.
    {
        std::vector<uint8_t> s4;
        s4.push_back(4);          // section number
        put_be(s4, 0, 2);         // number of coordinate values
        put_be(s4, 0, 2);         // product definition template number 4.0
        // PDT 4.0 body, ~25 octets; fill with zeros.
        for (int i = 0; i < 25; ++i) s4.push_back(0);
        uint32_t s4len = (uint32_t)(s4.size() + 4);
        std::vector<uint8_t> hdr;
        put_be(hdr, s4len, 4);
        msg.insert(msg.end(), hdr.begin(), hdr.end());
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // Section 5 (Data Representation): length(4) secnum(1=5) numpts(4)
    //   drtnum(2) + DRT body.  For complex packing (5.2/5.3):
    //   idrstmpl[0] reference value (4, IEEE)
    //   idrstmpl[1] binary scale factor (2)
    //   idrstmpl[2] decimal scale factor (2)
    //   idrstmpl[3] number of bits (nbits) (1)  <-- controlled
    //   idrstmpl[4] type of original field values (1)
    //   then complex-packing fields...
    {
        std::vector<uint8_t> s5;
        uint32_t ndpts = (uint32_t)Nx * (uint32_t)Ny;
        s5.push_back(5);          // section number
        put_be(s5, ndpts, 4);     // number of data points
        put_be(s5, drsnum, 2);    // data representation template number (2 or 3)
        // DRT body for complex packing.
        put_be(s5, 0, 4);         // reference value (IEEE 0.0)
        put_be(s5, 0, 2);         // binary scale factor
        put_be(s5, 0, 2);         // decimal scale factor
        s5.push_back(nbits);      // number of bits (controlled)
        s5.push_back(0);          // type of original field values
        // complex packing fields (group splitting etc.) - minimal, mostly zeros.
        s5.push_back(1);          // group splitting method
        s5.push_back(0);          // missing value management
        put_be(s5, 0, 4);         // primary missing value substitute
        put_be(s5, 0, 4);         // secondary missing value substitute
        put_be(s5, 1, 4);         // number of groups
        s5.push_back(0);          // reference for group widths
        s5.push_back(nbits);      // number of bits for group widths
        put_be(s5, 0, 4);         // reference for group lengths
        s5.push_back(1);          // length increment for group lengths
        put_be(s5, ndpts, 4);     // true length of last group
        s5.push_back(nbits);      // number of bits for scaled group lengths
        if (drsnum == 3) {
            s5.push_back(1);      // order of spatial differencing
            s5.push_back(2);      // number of octets for extra descriptors
        }
        uint32_t s5len = (uint32_t)(s5.size() + 4);
        std::vector<uint8_t> hdr;
        put_be(hdr, s5len, 4);
        msg.insert(msg.end(), hdr.begin(), hdr.end());
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // Section 6 (Bitmap): length(4=6) secnum(1=6) bmapind(1=255 no bitmap)
    {
        std::vector<uint8_t> s6;
        put_be(s6, 6, 4);
        s6.push_back(6);
        s6.push_back(255);        // no bitmap
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // Section 7 (Data): length(4) secnum(1=7) + payload (deliberately short).
    // sec7len controls how many payload bytes we actually write — this is the
    // field that can be inconsistent with ndpts*nbits, driving the overread.
    {
        size_t want = sec7len;
        if (want > payloadLen) want = payloadLen;
        std::vector<uint8_t> s7;
        uint32_t s7len = (uint32_t)(want + 5);
        put_be(s7, s7len, 4);
        s7.push_back(7);
        for (size_t i = 0; i < want; ++i) s7.push_back(payload[i]);
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // Section 8: "7777"
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length (section 0, 8-byte field).
    {
        uint64_t tot = msg.size();
        for (int i = 0; i < 8; ++i)
            msg[totlenPos + i] = (uint8_t)((tot >> (8 * (7 - i))) & 0xFF);
    }

    // ---- Feed to the GRIB driver via the public GDAL open API ----
    const char *fname = "/vsimem/grib_comunpack_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()), msg.size(), FALSE);
    if (!fp) {
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *drivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = nullptr;
    try {
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER, drivers, nullptr, nullptr);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    if (hDS) {
        // Drive a band read as well: this exercises GRIBRasterBand::LoadData,
        // the OTHER caller of ReadGribData (sibling route H7 overlap), through
        // the complex-packing DRS we built. ReadGribData already runs during
        // Open for band 1, but a RasterIO request re-enters the decode path
        // for the requested window.
        try {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands; ++b) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand) continue;
                int xs = GDALGetRasterBandXSize(hBand);
                int ys = GDALGetRasterBandYSize(hBand);
                if (xs <= 0 || ys <= 0) continue;
                // Clamp read window to keep per-input work small.
                int rx = xs > 16 ? 16 : xs;
                int ry = ys > 16 ? 16 : ys;
                std::vector<double> buf((size_t)rx * ry);
                GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                             buf.data(), rx, ry, GDT_Float64, 0, 0);
            }
        } catch (...) {
            // swallow
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}