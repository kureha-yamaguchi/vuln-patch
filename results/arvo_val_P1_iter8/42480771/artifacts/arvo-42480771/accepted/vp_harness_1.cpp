/******************************************************************************
 * GRIB2 PNG-template fuzz harness (sibling hypothesis H2: pngunpack).
 *
 * Root cause under test: gbits/simunpack/comunpack/pngunpack assume the
 * packed data buffer (section 7) is consistent with ndpts (from section 3)
 * and nbits (from the DRS template).  This harness drives GDAL's GRIB driver
 * through the public GDALOpenEx() API with a GRIB2 message whose Data
 * Representation Section (section 5) declares the PNG template (5.41) so that
 * g2_unpack7 routes to the PNG branch -> dec_png -> pngunpack -> gbits, along
 * a code path the original PoC (simple packing, template 5.0) did not take.
 *
 * We keep the reference harness's bytes-to-API mapping: the fuzzed bytes are
 * written verbatim into an in-memory file and handed to the opener, so the
 * recorded PoC remains a valid seed.  The harness then splices the fuzz bytes
 * into the GRIB2 fields that matter (grid point count, PNG template entries,
 * section 7 payload) while fixing only the container bytes that make the
 * library take the PNG branch.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "gdal.h"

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

// Append a big-endian integer of nbytes width to a byte vector.
static void PutBE(std::vector<uint8_t> &v, uint64_t val, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; --i)
        v.push_back(static_cast<uint8_t>((val >> (8 * i)) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Minimum bytes we need to carve the controlling fields.
    // We carve: ndpts (grid point count), nbits (idrstmpl[3]), and use the
    // remainder as the PNG payload for section 7.
    if (size < 8)
        return 0;

    // Carve controlling fields from the fuzz bytes.  Give the fuzzer the whole
    // range (no clamping to "safe" values) so it can make ndpts/nbits exceed
    // the actual section-7 payload length.
    const uint32_t ndpts =
        (static_cast<uint32_t>(data[0]) << 24) |
        (static_cast<uint32_t>(data[1]) << 16) |
        (static_cast<uint32_t>(data[2]) << 8)  |
        (static_cast<uint32_t>(data[3]));
    const uint8_t nbits = data[4];

    // The remaining bytes are the raw PNG stream spliced into section 7.
    const uint8_t *payload = data + 5;
    const size_t payloadLen = size - 5;

    // --- Build a GRIB2 message with DRS template 5.41 (PNG) ---------------
    //
    // GRIB2 layout:
    //   Section 0 (16 bytes): "GRIB" <reserved:2> <discipline:1> <edition:1>
    //                         <total length:8>
    //   Section 1 (identification)
    //   Section 3 (grid definition)  -> defines ndpts
    //   Section 5 (data representation) -> template 5.41, idrstmpl[3]=nbits
    //   Section 6 (bitmap)            -> no bitmap
    //   Section 7 (data)              -> PNG payload
    //   Section 8 "7777"
    //
    // We keep every container field fixed except the ones the fuzzer owns.

    std::vector<uint8_t> msg;

    // --- Section 0 ---
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0x00); msg.push_back(0x00);  // reserved
    msg.push_back(0x00);                        // discipline 0 (meteorological)
    msg.push_back(0x02);                        // edition 2
    // total length placeholder (8 bytes) -- filled after assembly
    const size_t sec0LenPos = msg.size();
    PutBE(msg, 0, 8);

    // --- Section 1 (identification) ---
    {
        std::vector<uint8_t> s1;
        PutBE(s1, 0, 4);                 // length placeholder
        s1.push_back(1);                 // section number
        PutBE(s1, 0, 2);                 // originating center
        PutBE(s1, 0, 2);                 // originating subcenter
        s1.push_back(0);                 // master tables version
        s1.push_back(0);                 // local tables version
        s1.push_back(1);                 // significance of ref time
        PutBE(s1, 2022, 2);              // year
        s1.push_back(6);                 // month
        s1.push_back(20);                // day
        s1.push_back(6);                 // hour
        s1.push_back(0);                 // minute
        s1.push_back(0);                 // second
        s1.push_back(0);                 // production status
        s1.push_back(1);                 // type of data
        const uint32_t len = static_cast<uint32_t>(s1.size());
        s1[0] = (len >> 24) & 0xFF; s1[1] = (len >> 16) & 0xFF;
        s1[2] = (len >> 8) & 0xFF;  s1[3] = len & 0xFF;
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // --- Section 3 (grid definition, template 3.0 lat/lon) ---
    // We put the fuzzer-controlled ndpts into the "number of data points"
    // field (octets 7-10) so the unpackers trust an attacker-chosen count.
    {
        std::vector<uint8_t> s3;
        PutBE(s3, 0, 4);                 // length placeholder
        s3.push_back(3);                 // section number
        s3.push_back(0);                 // source of grid definition
        PutBE(s3, ndpts, 4);             // number of data points (attacker)
        s3.push_back(0);                 // number of octets for optional list
        s3.push_back(0);                 // interpretation of list
        PutBE(s3, 0, 2);                 // grid definition template number 3.0
        // Template 3.0 body (a reasonable-but-ignored lat/lon grid).
        s3.push_back(6);                 // shape of the earth
        s3.push_back(0);                 // scale factor radius
        PutBE(s3, 0, 4);                 // scaled value radius
        s3.push_back(0);                 // scale factor major axis
        PutBE(s3, 0, 4);                 // scaled value major axis
        s3.push_back(0);                 // scale factor minor axis
        PutBE(s3, 0, 4);                 // scaled value minor axis
        PutBE(s3, 1, 4);                 // Ni (points along parallel)
        PutBE(s3, 1, 4);                 // Nj (points along meridian)
        PutBE(s3, 0, 4);                 // basic angle
        PutBE(s3, 0xFFFFFFFF, 4);        // subdivisions
        PutBE(s3, 0, 4);                 // La1
        PutBE(s3, 0, 4);                 // Lo1
        s3.push_back(0);                 // resolution and component flags
        PutBE(s3, 0, 4);                 // La2
        PutBE(s3, 0, 4);                 // Lo2
        PutBE(s3, 0, 4);                 // Di
        PutBE(s3, 0, 4);                 // Dj
        s3.push_back(0);                 // scanning mode
        const uint32_t len = static_cast<uint32_t>(s3.size());
        s3[0] = (len >> 24) & 0xFF; s3[1] = (len >> 16) & 0xFF;
        s3[2] = (len >> 8) & 0xFF;  s3[3] = len & 0xFF;
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // --- Section 4 (product definition, template 4.0) ---
    {
        std::vector<uint8_t> s4;
        PutBE(s4, 0, 4);                 // length placeholder
        s4.push_back(4);                 // section number
        PutBE(s4, 0, 2);                 // number of coordinate values
        PutBE(s4, 0, 2);                 // product definition template 4.0
        // Template 4.0 body (15 octets of fields we leave at defaults).
        s4.push_back(0);                 // parameter category
        s4.push_back(0);                 // parameter number
        s4.push_back(0);                 // type of generating process
        s4.push_back(0);                 // background process
        s4.push_back(0);                 // analysis/forecast process id
        PutBE(s4, 0, 2);                 // hours after reference time cutoff
        s4.push_back(0);                 // minutes after reference time cutoff
        s4.push_back(1);                 // indicator of unit of time range
        PutBE(s4, 0, 4);                 // forecast time
        s4.push_back(1);                 // type of first fixed surface
        s4.push_back(0);                 // scale factor of first surface
        PutBE(s4, 0, 4);                 // scaled value of first surface
        s4.push_back(0xFF);              // type of second fixed surface
        s4.push_back(0);                 // scale factor of second surface
        PutBE(s4, 0, 4);                 // scaled value of second surface
        const uint32_t len = static_cast<uint32_t>(s4.size());
        s4[0] = (len >> 24) & 0xFF; s4[1] = (len >> 16) & 0xFF;
        s4[2] = (len >> 8) & 0xFF;  s4[3] = len & 0xFF;
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // --- Section 5 (data representation, template 5.41 = PNG) ---
    // idrstmpl layout for 5.41:
    //   [0] reference value (IEEE 32-bit)
    //   [1] binary scale factor (2 bytes)
    //   [2] decimal scale factor (2 bytes)
    //   [3] number of bits per value (1 byte)  <-- attacker (nbits)
    //   [4] type of original field values (1 byte)
    {
        std::vector<uint8_t> s5;
        PutBE(s5, 0, 4);                 // length placeholder
        s5.push_back(5);                 // section number
        PutBE(s5, ndpts, 4);             // number of data points (attacker)
        PutBE(s5, 41, 2);                // data representation template 5.41 (PNG)
        PutBE(s5, 0, 4);                 // reference value (IEEE)
        PutBE(s5, 0, 2);                 // binary scale factor
        PutBE(s5, 0, 2);                 // decimal scale factor
        s5.push_back(nbits);             // bits per value (attacker)
        s5.push_back(0);                 // type of original field values
        const uint32_t len = static_cast<uint32_t>(s5.size());
        s5[0] = (len >> 24) & 0xFF; s5[1] = (len >> 16) & 0xFF;
        s5[2] = (len >> 8) & 0xFF;  s5[3] = len & 0xFF;
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // --- Section 6 (bitmap, none present) ---
    {
        std::vector<uint8_t> s6;
        PutBE(s6, 0, 4);                 // length placeholder
        s6.push_back(6);                 // section number
        s6.push_back(0xFF);              // bitmap indicator: no bitmap
        const uint32_t len = static_cast<uint32_t>(s6.size());
        s6[0] = (len >> 24) & 0xFF; s6[1] = (len >> 16) & 0xFF;
        s6[2] = (len >> 8) & 0xFF;  s6[3] = len & 0xFF;
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // --- Section 7 (data) -- fuzzer-owned PNG payload ---
    {
        std::vector<uint8_t> s7;
        PutBE(s7, 0, 4);                 // length placeholder
        s7.push_back(7);                 // section number
        s7.insert(s7.end(), payload, payload + payloadLen);
        const uint32_t len = static_cast<uint32_t>(s7.size());
        s7[0] = (len >> 24) & 0xFF; s7[1] = (len >> 16) & 0xFF;
        s7[2] = (len >> 8) & 0xFF;  s7[3] = len & 0xFF;
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // --- Section 8 ("7777") ---
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Fix up total message length in section 0.
    {
        const uint64_t total = msg.size();
        for (int i = 0; i < 8; ++i)
            msg[sec0LenPos + i] =
                static_cast<uint8_t>((total >> (8 * (7 - i))) & 0xFF);
    }

    // Also keep the raw PoC mapping reachable: if the fuzzed bytes already
    // start with a GRIB signature, prefer opening them verbatim so the
    // recorded PoC (and simple-packing mutations) still flow through.
    const bool rawIsGrib =
        (size >= 4 && data[0] == 'G' && data[1] == 'R' &&
         data[2] == 'I' && data[3] == 'B');

    const char *memName = "/vsimem/grib_h2_fuzz.grb2";

    GDALDatasetH hDS = nullptr;

    CPLPushErrorHandler(CPLQuietErrorHandler);
    try
    {
        const uint8_t *openData;
        size_t openLen;
        std::vector<uint8_t> rawCopy;

        if (rawIsGrib)
        {
            rawCopy.assign(data, data + size);
            openData = rawCopy.data();
            openLen = rawCopy.size();
        }
        else
        {
            openData = msg.data();
            openLen = msg.size();
        }

        VSILFILE *fp = VSIFileFromMemBuffer(
            memName,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(openData)),
            static_cast<vsi_l_offset>(openLen),
            FALSE);
        if (fp)
            VSIFCloseL(fp);

        const char *const apszDrivers[] = { "GRIB", nullptr };
        hDS = GDALOpenEx(memName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         apszDrivers, nullptr, nullptr);

        if (hDS != nullptr)
        {
            // Touch a band to drive the LoadData/ReadGribData path too,
            // exercising the band-read entry into the same unpacker chain.
            const int nBands = GDALGetRasterCount(hDS);
            if (nBands >= 1)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand != nullptr)
                {
                    int nXSize = GDALGetRasterBandXSize(hBand);
                    int nYSize = GDALGetRasterBandYSize(hBand);
                    if (nXSize > 0 && nYSize > 0 &&
                        static_cast<int64_t>(nXSize) * nYSize < (1 << 20))
                    {
                        std::vector<double> buf(
                            static_cast<size_t>(nXSize) * nYSize);
                        GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, nYSize,
                                     buf.data(), nXSize, nYSize,
                                     GDT_Float64, 0, 0);
                    }
                }
            }
            GDALClose(hDS);
            hDS = nullptr;
        }
    }
    catch (...)
    {
        if (hDS != nullptr)
            GDALClose(hDS);
        CPLPopErrorHandler();
        VSIUnlink(memName);
        return 0;
    }

    CPLPopErrorHandler();
    VSIUnlink(memName);
    return 0;
}