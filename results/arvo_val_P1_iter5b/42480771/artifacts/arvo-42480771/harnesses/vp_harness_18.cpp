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

// Helper: append big-endian integer of nbytes to a byte vector.
static void put_be(std::vector<uint8_t> &v, uint64_t val, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; --i)
        v.push_back(static_cast<uint8_t>((val >> (8 * i)) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_NORMALIZE_UNITS", "NO");
        inited = true;
    }

    if (size < 16)
        return 0;

    // --- Carve the controlling fields from the fuzz bytes. ---
    // These are the fields that select the g2_unpack4 path and shape its
    // template-length / section-length trust relationship.
    //
    // sec4_len   : claimed length of section 4 (we will deliberately make the
    //              body shorter than the PDT it implies).
    // pdtnum     : Product Definition Template number (is4 selector). Large /
    //              unusual values route into template entries g2_unpack4
    //              reads via gbits.
    // numcoord   : number of coordinate values claimed (also read via gbits in
    //              the PDS parsing path).
    // nx, ny     : grid dimensions for section 3 (feed ndpts downstream too).
    size_t p = 0;
    uint32_t sec4_len = (static_cast<uint32_t>(data[p]) << 8) | data[p + 1]; p += 2;
    uint16_t pdtnum   = (static_cast<uint16_t>(data[p]) << 8) | data[p + 1]; p += 2;
    uint16_t numcoord = (static_cast<uint16_t>(data[p]) << 8) | data[p + 1]; p += 2;
    uint16_t nx       = (static_cast<uint16_t>(data[p]) << 8) | data[p + 1]; p += 2;
    uint16_t ny       = (static_cast<uint16_t>(data[p]) << 8) | data[p + 1]; p += 2;

    // Remaining bytes are spliced into the section-4 PDT body (deliberately
    // short so gbits walks past it).
    const uint8_t *pdt_body = data + p;
    size_t pdt_body_len = size - p;

    std::vector<uint8_t> msg;

    // --- Section 0: Indicator Section ("GRIB", reserved, discipline, edition 2, total length). ---
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0); msg.push_back(0);   // reserved
    msg.push_back(0);                     // discipline 0 (meteorological)
    msg.push_back(2);                     // edition 2
    size_t totlen_pos = msg.size();
    put_be(msg, 0, 8);                    // total length placeholder (fix later)

    // --- Section 1: Identification Section (21 octets, minimal). ---
    {
        std::vector<uint8_t> s1;
        put_be(s1, 0, 4);                 // length placeholder
        s1.push_back(1);                  // section number 1
        put_be(s1, 7, 2);                 // originating centre
        put_be(s1, 0, 2);                 // sub-centre
        s1.push_back(2);                  // master tables version
        s1.push_back(0);                  // local tables version
        s1.push_back(0);                  // significance of ref time
        put_be(s1, 2020, 2);              // year
        s1.push_back(1);                  // month
        s1.push_back(1);                  // day
        s1.push_back(0);                  // hour
        s1.push_back(0);                  // minute
        s1.push_back(0);                  // second
        s1.push_back(0);                  // production status
        s1.push_back(1);                  // type of data
        uint32_t l = static_cast<uint32_t>(s1.size());
        s1[0] = (l >> 24) & 0xFF; s1[1] = (l >> 16) & 0xFF;
        s1[2] = (l >> 8) & 0xFF;  s1[3] = l & 0xFF;
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // --- Section 3: Grid Definition Section. Template 3.0 (lat/lon). ---
    // We make a valid-ish section 3 so that parsing reaches section 4; the grid
    // point count (nx*ny) is carved from the fuzz bytes to vary ndpts.
    {
        std::vector<uint8_t> s3;
        put_be(s3, 0, 4);                 // length placeholder
        s3.push_back(3);                  // section number 3
        s3.push_back(0);                  // source of grid definition
        uint32_t ngp = static_cast<uint32_t>(nx) * static_cast<uint32_t>(ny);
        put_be(s3, ngp, 4);               // number of data points
        s3.push_back(0);                  // octets for optional list
        s3.push_back(0);                  // interpretation of list
        put_be(s3, 0, 2);                 // grid definition template number 3.0
        // Template 3.0 body (lat/lon) — fill enough bytes to be a complete
        // template (72 octets of template data for 3.0). Use reasonable values.
        put_be(s3, 6, 1);                 // shape of earth
        s3.push_back(0);                  // scale factor radius
        put_be(s3, 0, 4);                 // scaled radius
        s3.push_back(0);                  // scale factor major axis
        put_be(s3, 0, 4);                 // scaled major axis
        s3.push_back(0);                  // scale factor minor axis
        put_be(s3, 0, 4);                 // scaled minor axis
        put_be(s3, nx, 4);                // Ni
        put_be(s3, ny, 4);                // Nj
        put_be(s3, 0, 4);                 // basic angle
        put_be(s3, 0xFFFFFFFF, 4);        // subdivisions
        put_be(s3, 0, 4);                 // La1
        put_be(s3, 0, 4);                 // Lo1
        s3.push_back(0x30);               // resolution and component flags
        put_be(s3, 1000000, 4);           // La2
        put_be(s3, 1000000, 4);           // Lo2
        put_be(s3, 1000, 4);              // Di
        put_be(s3, 1000, 4);              // Dj
        s3.push_back(0x40);               // scanning mode
        uint32_t l = static_cast<uint32_t>(s3.size());
        s3[0] = (l >> 24) & 0xFF; s3[1] = (l >> 16) & 0xFF;
        s3[2] = (l >> 8) & 0xFF;  s3[3] = l & 0xFF;
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // --- Section 4: Product Definition Section. ---
    // THIS is the target: we claim a PDT number and numcoord, but provide a
    // short body. g2_unpack4 trusts the section length / template layout and
    // reads PDT entries via gbits, walking past the end of the message buffer
    // when the body is too short for the implied template.
    {
        std::vector<uint8_t> s4;
        put_be(s4, 0, 4);                 // length placeholder (patched below)
        s4.push_back(4);                  // section number 4
        put_be(s4, numcoord, 2);          // number of coordinate values (fuzzed)
        put_be(s4, pdtnum, 2);            // product definition template number (fuzzed)
        // Splice fuzz bytes directly as the (deliberately short) PDT body.
        s4.insert(s4.end(), pdt_body, pdt_body + pdt_body_len);

        // Patch in the fuzz-controlled claimed length (not the real length), so
        // the parser's trust in the length field is exercised against a body of
        // a different size. Give libFuzzer the whole range by not clamping.
        uint32_t claimed = sec4_len;
        s4[0] = (claimed >> 24) & 0xFF; s4[1] = (claimed >> 16) & 0xFF;
        s4[2] = (claimed >> 8) & 0xFF;  s4[3] = claimed & 0xFF;
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // --- Section 5: Data Representation Section. Template 5.0 (simple). ---
    {
        std::vector<uint8_t> s5;
        put_be(s5, 0, 4);                 // length placeholder
        s5.push_back(5);                  // section number 5
        uint32_t ndpts = static_cast<uint32_t>(nx) * static_cast<uint32_t>(ny);
        put_be(s5, ndpts, 4);             // number of data points
        put_be(s5, 0, 2);                 // data representation template 5.0
        put_be(s5, 0, 4);                 // reference value (IEEE float, 0.0)
        put_be(s5, 0, 2);                 // binary scale factor
        put_be(s5, 0, 2);                 // decimal scale factor
        s5.push_back(8);                  // number of bits per value
        s5.push_back(0);                  // type of original field values
        uint32_t l = static_cast<uint32_t>(s5.size());
        s5[0] = (l >> 24) & 0xFF; s5[1] = (l >> 16) & 0xFF;
        s5[2] = (l >> 8) & 0xFF;  s5[3] = l & 0xFF;
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // --- Section 6: Bit-Map Section (no bitmap). ---
    {
        std::vector<uint8_t> s6;
        put_be(s6, 0, 4);                 // length placeholder
        s6.push_back(6);                  // section number 6
        s6.push_back(255);                // bitmap indicator: none
        uint32_t l = static_cast<uint32_t>(s6.size());
        s6[0] = (l >> 24) & 0xFF; s6[1] = (l >> 16) & 0xFF;
        s6[2] = (l >> 8) & 0xFF;  s6[3] = l & 0xFF;
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // --- Section 7: Data Section (small). ---
    {
        std::vector<uint8_t> s7;
        put_be(s7, 0, 4);                 // length placeholder
        s7.push_back(7);                  // section number 7
        // A few data bytes; intentionally tiny relative to ndpts.
        s7.push_back(0); s7.push_back(0); s7.push_back(0); s7.push_back(0);
        uint32_t l = static_cast<uint32_t>(s7.size());
        s7[0] = (l >> 24) & 0xFF; s7[1] = (l >> 16) & 0xFF;
        s7[2] = (l >> 8) & 0xFF;  s7[3] = l & 0xFF;
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // --- Section 8: End Section "7777". ---
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length into section 0.
    {
        uint64_t total = msg.size();
        for (int i = 0; i < 8; ++i)
            msg[totlen_pos + i] =
                static_cast<uint8_t>((total >> (8 * (7 - i))) & 0xFF);
    }

    // --- Hand the crafted container to the GRIB driver through GDALOpenEx. ---
    const char *fname = "/vsimem/grib_h6_unpack4.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const apszDrivers[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers, nullptr, nullptr);

    if (hDS)
    {
        // Touch bands to force the deeper decode path (ReadGribData ->
        // ReadGrib2Record -> g2_getfld) if Open did not already do so.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                static_cast<int64_t>(nXSize) * nYSize < (1 << 20))
            {
                std::vector<float> buf(static_cast<size_t>(nXSize));
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             buf.data(), nXSize, 1, GDT_Float32, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}