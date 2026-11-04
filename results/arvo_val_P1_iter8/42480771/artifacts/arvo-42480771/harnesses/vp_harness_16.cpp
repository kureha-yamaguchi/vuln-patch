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

// We drive the GRIB raster driver through the generic GDAL open API.
// The anchor path is GDALOpenEx -> GRIBDataset::Open -> ReadGribData ->
//   ReadGrib2Record -> unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack3 -> gbits.
// We splice the fuzzer-controlled bytes into GRIB2 section 3 (grid
// definition) length/template fields so section 3 advertises a template
// or point count demanding more gbits reads than the section bytes supply.

static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void put_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}

extern "C" int LLVMFuzzerInitialize(int * /*argc*/, char *** /*argv*/) {
    GDALAllRegister();
    // During fuzzing the GRIB driver skips Identify(); keep normalization on.
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = [] {
        GDALAllRegister();
        return true;
    }();
    (void)inited;

    // Carve the controlling section-3 fields from the fuzz input explicitly,
    // giving libFuzzer the full range (no clamping to "safe" values).
    // Layout of carved header:
    //   [0..1]  sec3 declared length (big-endian u16)  -> lensec3
    //   [2..5]  number of grid points (big-endian u32) -> ndpts/ngrdpts
    //   [6..7]  grid definition template number (u16)
    //   [8]     number of octets for optional list
    //   [9]     interpretation of optional list
    //   rest    raw section-3 template/optlist payload bytes
    if (size < 10)
        return 0;

    uint16_t lensec3   = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t ngrdpts   = ((uint32_t)data[2] << 24) | ((uint32_t)data[3] << 16) |
                         ((uint32_t)data[4] << 8) | (uint32_t)data[5];
    uint16_t gdtnum    = (uint16_t)((data[6] << 8) | data[7]);
    uint8_t  noptlist  = data[8];
    uint8_t  interpopt = data[9];

    const uint8_t *payload = data + 10;
    size_t payload_len = size - 10;

    std::vector<uint8_t> msg;
    msg.reserve(size + 128);

    // ----- Section 0 (Indicator) : 16 octets -----
    msg.push_back('G');
    msg.push_back('R');
    msg.push_back('I');
    msg.push_back('B');
    msg.push_back(0);   // reserved
    msg.push_back(0);   // reserved
    msg.push_back(0);   // discipline
    msg.push_back(2);   // GRIB edition 2
    // total message length (octets 9..16, 8 bytes). Fill later.
    size_t totalLenPos = msg.size();
    for (int i = 0; i < 8; i++)
        msg.push_back(0);

    // ----- Section 1 (Identification) : fixed 21 octets -----
    put_u32(msg, 21);            // length
    msg.push_back(1);            // section number
    put_u16(msg, 7);             // originating centre
    put_u16(msg, 0);             // sub-centre
    msg.push_back(2);            // master tables version
    msg.push_back(1);            // local tables version
    msg.push_back(1);            // significance of ref time
    put_u16(msg, 2024);          // year
    msg.push_back(6);            // month
    msg.push_back(20);           // day
    msg.push_back(6);            // hour
    msg.push_back(0);            // minute
    msg.push_back(0);            // second
    msg.push_back(0);            // production status
    msg.push_back(1);            // type of data

    // ----- Section 3 (Grid Definition) : malformed on purpose -----
    // Real structure:
    //   octets 1-4 : length of section (we use fuzzed lensec3)
    //   octet  5   : section number (=3)
    //   octet  6   : source of grid definition
    //   octets 7-10: number of data points
    //   octet 11   : number of octets for optional list of numbers
    //   octet 12   : interpretation of list
    //   octets 13-14: grid definition template number
    //   octets 15.. : grid definition template, then optional list
    //
    // We put a fuzzer-chosen (possibly too-small) length while the point
    // count / template demand more gbits reads than payload supplies.
    size_t sec3Start = msg.size();
    put_u32(msg, lensec3);       // length (fuzzer-controlled, may lie)
    msg.push_back(3);            // section number
    msg.push_back(0);            // source of grid definition = 0 (template)
    put_u32(msg, ngrdpts);       // number of data points (fuzzer-controlled)
    msg.push_back(noptlist);     // number of octets for optional list
    msg.push_back(interpopt);    // interpretation of list
    put_u16(msg, gdtnum);        // grid definition template number
    // append whatever fuzzed template/optlist bytes we have (possibly short)
    for (size_t i = 0; i < payload_len; i++)
        msg.push_back(payload[i]);
    (void)sec3Start;

    // ----- Section 4 (Product Definition) : minimal template 4.0 -----
    // length 34, section 4, NV=0, template number 0, then 25 template octets.
    {
        std::vector<uint8_t> s4;
        put_u16(s4, 0);          // number of coordinate values after template
        put_u16(s4, 0);          // product definition template number (4.0)
        // 25 octets of template 4.0 content (zeros are acceptable)
        for (int i = 0; i < 25; i++)
            s4.push_back(0);
        uint32_t len4 = (uint32_t)(5 + s4.size());
        put_u32(msg, len4);
        msg.push_back(4);
        for (uint8_t b : s4)
            msg.push_back(b);
    }

    // ----- Section 5 (Data Representation) : simple packing (5.0) -----
    {
        std::vector<uint8_t> s5;
        put_u32(s5, ngrdpts);    // number of data points (matches sec3)
        put_u16(s5, 0);          // data representation template number = 0
        // Template 5.0: reference value (4), binary scale (2),
        // decimal scale (2), number of bits (1), original field type (1)
        put_u32(s5, 0);          // reference value (IEEE float)
        put_u16(s5, 0);          // binary scale factor
        put_u16(s5, 0);          // decimal scale factor
        s5.push_back(8);         // number of bits per value
        s5.push_back(0);         // type of original field values
        uint32_t len5 = (uint32_t)(5 + s5.size());
        put_u32(msg, len5);
        msg.push_back(5);
        for (uint8_t b : s5)
            msg.push_back(b);
    }

    // ----- Section 6 (Bitmap) : no bitmap -----
    {
        put_u32(msg, 6);         // length
        msg.push_back(6);        // section number
        msg.push_back(255);      // bitmap indicator: 255 = no bitmap
    }

    // ----- Section 7 (Data) : small packed field -----
    {
        std::vector<uint8_t> s7;
        // a handful of data bytes; may be too short for ngrdpts*8 bits,
        // but the section-3 parse happens first in g2_getfld.
        for (int i = 0; i < 16; i++)
            s7.push_back(0);
        uint32_t len7 = (uint32_t)(5 + s7.size());
        put_u32(msg, len7);
        msg.push_back(7);
        for (uint8_t b : s7)
            msg.push_back(b);
    }

    // ----- Section 8 (End) : "7777" -----
    msg.push_back('7');
    msg.push_back('7');
    msg.push_back('7');
    msg.push_back('7');

    // Patch total message length (8-byte field at totalLenPos).
    uint64_t total = (uint64_t)msg.size();
    for (int i = 0; i < 8; i++)
        msg[totalLenPos + i] = (uint8_t)((total >> (8 * (7 - i))) & 0xFF);

    // Hand the constructed GRIB2 message to the GRIB driver via an in-memory
    // file and the generic open API, exactly how the format expects raw bytes.
    const char *fname = "/vsimem/grib_sect3_fuzz.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try {
        const char *const apszDrivers[] = {"GRIB", nullptr};
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         apszDrivers, nullptr, nullptr);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    if (hDS != nullptr) {
        // Drive a band read too, exercising the LoadData path into the same
        // decode chain for any additional subgrids/records.
        try {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; b++) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (hBand == nullptr)
                    continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0)
                    continue;
                if ((int64_t)nXSize * nYSize > 1 << 20)
                    continue;
                std::vector<double> buf((size_t)nXSize);
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1, buf.data(),
                             nXSize, 1, GDT_Float64, 0, 0);
            }
        } catch (...) {
            // fall through to cleanup
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}