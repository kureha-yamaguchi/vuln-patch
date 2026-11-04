#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Route H1: simple-packing (DRT 5.0) data unpack path.
//
// Rather than feed the raw PoC through the generic GDALOpen path (which the
// accepted harness already walks), this harness synthesises a GRIB2 edition-2
// message IN THE HARNESS, with fixed header/section framing that forces the
// decoder into the idrsnum==0 branch of g2_unpack7 -> simunpack -> gbits,
// while letting the fuzzer own the three fields that control the root cause:
//   * Nx, Ny  (section 3 grid -> ndpts)
//   * nbits   (section 5 DRT 5.0 bit depth)
//   * the number of actual packed bytes present in section 7
// This is the direct dialect: the fuzzer starts INSIDE the simple-packing
// container instead of having to re-derive it from the PoC's byte layout, so
// its mutations explore ndpts*nbits versus available-bytes mismatches rather
// than wandering through the generic open logic.
//
// Public entry point used: GDALOpenEx on an in-memory /vsimem buffer. Then we
// additionally read the first raster band (GDALGetRasterBand + GDALRasterIO)
// to force GRIBRasterBand::LoadData -> ReadGribData a second time if band
// creation deferred the decode, opening a route the generic OGR fuzzer does
// not take (it is a vector driver path and never touches raster IO here).

static void put_u16(std::vector<uint8_t>& b, uint32_t v)
{
    b.push_back((v >> 8) & 0xff);
    b.push_back(v & 0xff);
}
static void put_u32(std::vector<uint8_t>& b, uint32_t v)
{
    b.push_back((v >> 24) & 0xff);
    b.push_back((v >> 16) & 0xff);
    b.push_back((v >> 8) & 0xff);
    b.push_back(v & 0xff);
}

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve the controlling fields from the first bytes. Give libFuzzer the
    // whole range for each; do NOT clamp to "safe" values.
    if (size < 8)
        return 0;

    uint32_t Nx    = ((uint32_t)data[0] << 8) | data[1];  // 0..65535
    uint32_t Ny    = ((uint32_t)data[2] << 8) | data[3];  // 0..65535
    uint32_t nbits = data[4];                             // 0..255 bit depth
    uint32_t sec7bytes = ((uint32_t)data[5] << 8) | data[6];  // declared/real packed byte count

    const uint8_t *payload = data + 7;
    size_t payloadLen = size - 7;

    // Keep the message small so execution stays fast. Clamp the number of
    // section-7 payload bytes we actually emit to what the fuzzer provided,
    // but let Nx/Ny/nbits be arbitrary so ndpts*nbits can vastly exceed the
    // available bits.
    if (sec7bytes > payloadLen)
        sec7bytes = (uint32_t)payloadLen;
    if (sec7bytes > 4096)
        sec7bytes = 4096;

    std::vector<uint8_t> msg;
    msg.reserve(256 + sec7bytes);

    // ---- Section 0 (Indicator) : "GRIB" + reserved + discipline + edition + totallen ----
    // We fill the total length after assembling everything.
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0x00); msg.push_back(0x00);  // reserved
    msg.push_back(0x00);                        // discipline 0 (meteorological)
    msg.push_back(0x02);                        // edition 2
    size_t totalLenPos = msg.size();
    put_u32(msg, 0);                            // placeholder total length (high 4 bytes)
    put_u32(msg, 0);                            // placeholder total length (low 4 bytes) -> octets 8..15 are 8-byte length

    // ---- Section 1 (Identification) : length(4)+num(1)+body ----
    // Minimal 21-octet section 1.
    {
        std::vector<uint8_t> s1;
        put_u32(s1, 21);          // length
        s1.push_back(1);          // section number
        put_u16(s1, 7);           // originating centre
        put_u16(s1, 0);           // sub-centre
        s1.push_back(2);          // master tables version
        s1.push_back(0);          // local tables version
        s1.push_back(0);          // significance of ref time
        put_u16(s1, 2020);        // year
        s1.push_back(1);          // month
        s1.push_back(1);          // day
        s1.push_back(0);          // hour
        s1.push_back(0);          // minute
        s1.push_back(0);          // second
        s1.push_back(0);          // production status
        s1.push_back(1);          // type of data
        // s1 now 21 bytes
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // ---- Section 3 (Grid Definition) : DRT uses ndpts = Nx*Ny from here ----
    // Grid Definition Template 3.0 (lat/lon). We set Ni(Nx) and Nj(Ny) which
    // drive the grid point count (nd2x3) consumed by the unpacker.
    {
        std::vector<uint8_t> s3;
        // We will backfill length.
        size_t lenPos = msg.size();
        put_u32(s3, 0);           // length placeholder
        s3.push_back(3);          // section number
        s3.push_back(0);          // source of grid definition
        put_u32(s3, Nx * Ny);     // number of data points
        s3.push_back(0);          // number of octets for optional list
        s3.push_back(0);          // interpretation of list
        put_u16(s3, 0);           // grid definition template number = 0 (lat/lon)
        // Template 3.0 body (common fields; sizes approximate the real layout)
        s3.push_back(0);          // shape of earth
        s3.push_back(0);          // scale factor of radius
        put_u32(s3, 0);           // scaled value of radius
        s3.push_back(0);          // scale factor major axis
        put_u32(s3, 0);           // scaled value major axis
        s3.push_back(0);          // scale factor minor axis
        put_u32(s3, 0);           // scaled value minor axis
        put_u32(s3, Nx);          // Ni (points along parallel)
        put_u32(s3, Ny);          // Nj (points along meridian)
        put_u32(s3, 0);           // basic angle
        put_u32(s3, 0xFFFFFFFF);  // subdivisions of basic angle
        put_u32(s3, 0);           // La1
        put_u32(s3, 0);           // Lo1
        s3.push_back(0x30);       // resolution and component flags
        put_u32(s3, 0);           // La2
        put_u32(s3, 0);           // Lo2
        put_u32(s3, 1);           // Di
        put_u32(s3, 1);           // Dj
        s3.push_back(0x40);       // scanning mode
        uint32_t s3len = (uint32_t)s3.size();
        s3[0] = (s3len >> 24) & 0xff;
        s3[1] = (s3len >> 16) & 0xff;
        s3[2] = (s3len >> 8) & 0xff;
        s3[3] = s3len & 0xff;
        (void)lenPos;
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // ---- Section 4 (Product Definition) : minimal PDT 4.0 ----
    {
        std::vector<uint8_t> s4;
        put_u32(s4, 0);           // length placeholder
        s4.push_back(4);          // section number
        put_u16(s4, 0);           // number of coordinate values
        put_u16(s4, 0);           // product definition template number = 0
        // PDT 4.0 body (parameter cat/number, process, time etc.)
        s4.push_back(0);          // parameter category
        s4.push_back(0);          // parameter number
        s4.push_back(2);          // type of generating process
        s4.push_back(0);          // background process
        s4.push_back(0);          // analysis/forecast process id
        put_u16(s4, 0);           // hours of observational data cutoff
        s4.push_back(0);          // minutes
        s4.push_back(1);          // indicator of unit of time range
        put_u32(s4, 0);           // forecast time
        s4.push_back(1);          // type of first fixed surface
        s4.push_back(0);          // scale factor of first fixed surface
        put_u32(s4, 0);           // scaled value of first fixed surface
        s4.push_back(0xFF);       // type of second fixed surface
        s4.push_back(0);          // scale factor second
        put_u32(s4, 0);           // scaled value second
        uint32_t s4len = (uint32_t)s4.size();
        s4[0] = (s4len >> 24) & 0xff;
        s4[1] = (s4len >> 16) & 0xff;
        s4[2] = (s4len >> 8) & 0xff;
        s4[3] = s4len & 0xff;
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // ---- Section 5 (Data Representation) : DRT 5.0 simple packing ----
    // ndpts here = Nx*Ny; DRT 5.0 carries reference, binary scale, decimal
    // scale, and nbits (octet index 20 in the full section). This is the field
    // the fuzzer owns that, combined with ndpts and a short section 7, makes
    // gbits over-read.
    {
        std::vector<uint8_t> s5;
        put_u32(s5, 0);           // length placeholder
        s5.push_back(5);          // section number
        put_u32(s5, Nx * Ny);     // number of data points
        put_u16(s5, 0);           // data representation template number = 0
        // Template 5.0 body
        put_u32(s5, 0);           // reference value R (IEEE float bits)
        put_u16(s5, 0);           // binary scale factor E
        put_u16(s5, 0);           // decimal scale factor D
        s5.push_back((uint8_t)nbits); // number of bits used for each packed value
        s5.push_back(0);          // type of original field values (0 = float)
        uint32_t s5len = (uint32_t)s5.size();
        s5[0] = (s5len >> 24) & 0xff;
        s5[1] = (s5len >> 16) & 0xff;
        s5[2] = (s5len >> 8) & 0xff;
        s5[3] = s5len & 0xff;
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // ---- Section 6 (Bit-Map) : no bitmap ----
    {
        std::vector<uint8_t> s6;
        put_u32(s6, 6);           // length = 6
        s6.push_back(6);          // section number
        s6.push_back(0xFF);       // bit-map indicator: no bitmap
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // ---- Section 7 (Data) : intentionally short relative to ndpts*nbits ----
    // This is where the root cause lives: declared length covers only
    // sec7bytes payload bytes, which can be far fewer than ceil(ndpts*nbits/8).
    {
        std::vector<uint8_t> s7;
        uint32_t s7len = 5 + sec7bytes;
        put_u32(s7, s7len);       // length
        s7.push_back(7);          // section number
        for (uint32_t i = 0; i < sec7bytes; ++i)
            s7.push_back(payload[i]);
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // ---- Section 8 (End) : "7777" ----
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Backfill the 8-byte total message length (octets 8..15, big-endian).
    {
        uint64_t total = msg.size();
        for (int i = 0; i < 8; ++i)
            msg[totalLenPos + i] = (uint8_t)((total >> (8 * (7 - i))) & 0xff);
    }

    // Hand the synthesised message to the real public API via /vsimem.
    const char *fname = "/vsimem/h1_simpack.grib2";
    VSIFCloseL(VSIFileFromMemBuffer(fname, msg.data(), msg.size(), FALSE));

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *drivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER,
                                  drivers, nullptr, nullptr);

    if (hDS)
    {
        // Drive the raster-IO route: forces LoadData / ReadGribData decode of
        // the simple-packing payload, reaching simunpack -> gbits along the
        // band path (distinct from the open-time inventory decode).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 2; ++b)
        {
            GDALRasterBandH hB = GDALGetRasterBand(hDS, b);
            if (!hB)
                continue;
            int nxs = GDALGetRasterBandXSize(hB);
            int nys = GDALGetRasterBandYSize(hB);
            if (nxs > 0 && nys > 0 && (int64_t)nxs * nys <= 4096)
            {
                std::vector<double> buf((size_t)nxs * nys, 0.0);
                GDALRasterIO(hB, GF_Read, 0, 0, nxs, nys,
                             buf.data(), nxs, nys, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}