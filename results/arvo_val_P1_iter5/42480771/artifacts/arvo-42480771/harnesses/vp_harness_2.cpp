#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// ------------------------------------------------------------------
// H2: pngunpack sibling of the simunpack/gbits heap-buffer-overflow.
//
// We build a GRIB2 edition-2 message in memory that routes g2_unpack7 into
// the PNG-packed branch (DRS Template 5.40 / 5.41, idrsnum == 40/41) with a
// large ndpts (derived from Section 3 Nx*Ny) and a short / crafted Section 7
// PNG payload, then hand it to GDALOpen via /vsimem. The fuzzer controls the
// controlling fields (idrsnum, nbits, Nx, Ny) and the PNG bytes.
// ------------------------------------------------------------------

static void put_be16(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void put_be32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void patch_be32(std::vector<uint8_t> &v, size_t off, uint32_t x)
{
    v[off + 0] = (x >> 24) & 0xFF;
    v[off + 1] = (x >> 16) & 0xFF;
    v[off + 2] = (x >> 8) & 0xFF;
    v[off + 3] = x & 0xFF;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Carve controlling fields from the fuzz input.
    // Give libFuzzer the whole range; do NOT clamp to "safe" values.
    if (size < 12)
        return 0;

    uint32_t Nx = (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
                  (uint32_t(data[2]) << 8) | uint32_t(data[3]);
    uint32_t Ny = (uint32_t(data[4]) << 24) | (uint32_t(data[5]) << 16) |
                  (uint32_t(data[6]) << 8) | uint32_t(data[7]);
    uint8_t  drsSel = data[8];          // select PNG template (40 or 41)
    uint8_t  nbits  = data[9];          // DRS nbits field (idrstmpl[3])
    uint8_t  bitdepth = data[10];       // PNG bit depth field (idrstmpl[?])
    uint8_t  scanMode = data[11];       // scan mode in section 3

    const uint8_t *payload = data + 12;
    size_t payloadLen = size - 12;

    uint16_t idrsnum = (drsSel & 1) ? 41 : 40;  // PNG templates

    std::vector<uint8_t> msg;

    // ---- Section 0 (Indicator) : 16 bytes ----
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0); msg.push_back(0);          // reserved
    msg.push_back(0);                             // discipline
    msg.push_back(2);                             // edition 2
    // total message length (8 bytes) : patched at end
    size_t totalLenOff = msg.size();
    put_be32(msg, 0);
    put_be32(msg, 0);

    // ---- Section 1 (Identification) ----
    {
        std::vector<uint8_t> s;
        put_be32(s, 0);          // length placeholder
        s.push_back(1);          // section number
        put_be16(s, 7);          // centre
        put_be16(s, 0);          // subcentre
        s.push_back(2);          // master tables version
        s.push_back(1);          // local tables version
        s.push_back(1);          // significance of ref time
        put_be16(s, 2022);       // year
        s.push_back(6);          // month
        s.push_back(20);         // day
        s.push_back(6);          // hour
        s.push_back(0);          // minute
        s.push_back(0);          // second
        s.push_back(0);          // production status
        s.push_back(1);          // type of processed data
        patch_be32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 3 (Grid Definition) : large grid -> large ndpts ----
    {
        std::vector<uint8_t> s;
        put_be32(s, 0);          // length placeholder
        s.push_back(3);          // section number
        s.push_back(0);          // source of grid def
        put_be32(s, Nx * Ny);    // number of data points (ndpts)
        s.push_back(0);          // num octets for optional list
        s.push_back(0);          // interpretation of list
        put_be16(s, 0);          // grid definition template number 3.0 (lat/lon)

        // Grid Definition Template 3.0 body (follow mapgrid widths).
        s.push_back(6);          // shape of earth
        s.push_back(0);          // scale factor radius
        put_be32(s, 0);          // scaled value radius
        s.push_back(0);          // scale factor major
        put_be32(s, 0);          // scaled value major
        s.push_back(0);          // scale factor minor
        put_be32(s, 0);          // scaled value minor
        put_be32(s, Nx);         // Ni  (Nx)
        put_be32(s, Ny);         // Nj  (Ny)
        put_be32(s, 0);          // basic angle
        put_be32(s, 0xFFFFFFFF); // subdivisions
        put_be32(s, 0);          // La1
        put_be32(s, 0);          // Lo1
        s.push_back(0x30);       // resolution and component flags
        put_be32(s, 1000000);    // La2
        put_be32(s, 1000000);    // Lo2
        put_be32(s, 1000);       // Di
        put_be32(s, 1000);       // Dj
        s.push_back(scanMode);   // scanning mode

        patch_be32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 4 (Product Definition) ----
    {
        std::vector<uint8_t> s;
        put_be32(s, 0);          // length placeholder
        s.push_back(4);          // section number
        put_be16(s, 0);          // number of coordinate values
        put_be16(s, 0);          // product definition template number 4.0

        // Product Definition Template 4.0 body.
        s.push_back(0);          // parameter category
        s.push_back(0);          // parameter number
        s.push_back(2);          // type of generating process
        s.push_back(0);          // background process
        s.push_back(0);          // analysis/forecast process id
        put_be16(s, 0);          // hours after ref time
        s.push_back(0);          // minutes after ref time
        s.push_back(1);          // indicator of unit of time range
        put_be32(s, 0);          // forecast time
        s.push_back(1);          // type of first fixed surface
        s.push_back(0);          // scale factor first surface
        put_be32(s, 0);          // scaled value first surface
        s.push_back(0xFF);       // type of second fixed surface
        s.push_back(0xFF);       // scale factor second surface
        put_be32(s, 0xFFFFFFFF); // scaled value second surface

        patch_be32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 5 (Data Representation) : PNG template 5.40/5.41 ----
    {
        std::vector<uint8_t> s;
        put_be32(s, 0);          // length placeholder
        s.push_back(5);          // section number
        put_be32(s, Nx * Ny);    // number of data points (ndpts)
        put_be16(s, idrsnum);    // data representation template number (40/41)

        // Data Representation Template 5.40 / 5.41 body.
        put_be32(s, 0);          // reference value (IEEE float) idrstmpl[0]
        put_be16(s, 0);          // binary scale factor      idrstmpl[1]
        put_be16(s, 0);          // decimal scale factor     idrstmpl[2]
        s.push_back(nbits);      // number of bits per value idrstmpl[3]  <-- fuzzed
        s.push_back(0);          // type of original field   idrstmpl[4]
        s.push_back(0);          // type of compression      idrstmpl[5]

        patch_be32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 6 (Bit-Map) : no bitmap ----
    {
        std::vector<uint8_t> s;
        put_be32(s, 0);          // length placeholder
        s.push_back(6);          // section number
        s.push_back(255);        // bitmap indicator : no bitmap
        patch_be32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 7 (Data) : crafted / short PNG payload ----
    {
        std::vector<uint8_t> s;
        put_be32(s, 0);          // length placeholder
        s.push_back(7);          // section number

        // Start with a minimal PNG signature then the fuzzed payload.
        static const uint8_t pngsig[8] =
            {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
        s.insert(s.end(), pngsig, pngsig + 8);
        // Sprinkle one controlling byte from fuzz input into the stream.
        s.push_back(bitdepth);
        // Append the fuzz payload as the rest of the (possibly truncated) PNG.
        s.insert(s.end(), payload, payload + payloadLen);

        patch_be32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 8 (End) ----
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length (8-byte big-endian; high 4 bytes zero).
    patch_be32(msg, totalLenOff, 0);
    patch_be32(msg, totalLenOff + 4, (uint32_t)msg.size());

    // Write to /vsimem and open through the public GDAL API.
    const char *fname = "/vsimem/grib_png_h2.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()), msg.size(), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_READONLY, nullptr, nullptr, nullptr);
    if (hDS)
    {
        // Exercise band reads as well (LoadData path).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hB = GDALGetRasterBand(hDS, b);
            if (!hB)
                continue;
            int xs = GDALGetRasterBandXSize(hB);
            int ys = GDALGetRasterBandYSize(hB);
            if (xs > 0 && ys > 0 && (int64_t)xs * ys < (1 << 16))
            {
                std::vector<double> buf((size_t)xs * ys);
                GDALRasterIO(hB, GF_Read, 0, 0, xs, ys, buf.data(),
                             xs, ys, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();

    VSIUnlink(fname);
    return 0;
}