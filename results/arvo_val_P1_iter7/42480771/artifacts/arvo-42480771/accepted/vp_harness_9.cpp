#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Build a GRIB2 skeleton in memory that drives GRIBDataset::Open ->
// ReadGrib2Record -> unpk_g2ncep -> g2_getfld -> g2_unpack7 and into the
// simple-packing / gbits path, with ndpts and the Section 7 length carved
// directly from the fuzz bytes so they can violate the buffer-length
// assumption that gbits/simunpack make (H7 / g2_unpack7 route).
//
// We assemble a minimal valid-enough GRIB2 message (Section 0, 1, 3, 4, 5,
// 7, and "7777") and splice the fuzzer-controlled fields into the spots that
// matter: ndpts (Section 3 grid point count), nbits (idrstmpl[3] in DRS 5.0),
// idrsnum (packing template selector), and the Section 7 length. The library
// parses them straight from the message, so these fields reach g2_unpack7
// unbounded.

static void PutU16(unsigned char *p, uint32_t v)
{
    p[0] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[1] = static_cast<unsigned char>(v & 0xFF);
}

static void PutU32(unsigned char *p, uint32_t v)
{
    p[0] = static_cast<unsigned char>((v >> 24) & 0xFF);
    p[1] = static_cast<unsigned char>((v >> 16) & 0xFF);
    p[2] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[3] = static_cast<unsigned char>(v & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized)
    {
        GDALAllRegister();
        initialized = true;
    }

    // Carve controlling fields from the fuzz bytes.
    // Need a few bytes for the knobs; the rest becomes Section 7 payload.
    if (size < 12)
        return 0;

    uint32_t ndpts = (static_cast<uint32_t>(data[0]) << 24) |
                     (static_cast<uint32_t>(data[1]) << 16) |
                     (static_cast<uint32_t>(data[2]) << 8) |
                     (static_cast<uint32_t>(data[3]));
    uint8_t nbits = data[4];            // idrstmpl[3] (bits per value)
    uint8_t idrsnum = data[5];          // packing template selector
    uint16_t sec7declared = static_cast<uint16_t>(
        (static_cast<uint16_t>(data[6]) << 8) | data[7]);

    // Grid definition: Nx, Ny (so that Nx*Ny / ndpts can mismatch Section 7).
    uint16_t Nx = static_cast<uint16_t>((static_cast<uint16_t>(data[8]) << 8) | data[9]);
    uint16_t Ny = static_cast<uint16_t>((static_cast<uint16_t>(data[10]) << 8) | data[11]);

    const uint8_t *payload = data + 12;
    size_t payloadLen = size - 12;

    // ---- Build message ----
    // We size each section and assemble a contiguous buffer.

    // Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1=2) + total len(8)
    const size_t SEC0 = 16;

    // Section 1 (Identification): length(4) secnum(1=1) + 16 body bytes = 21
    const size_t SEC1 = 21;

    // Section 3 (Grid Definition, template 3.0): we craft a fixed-size GDT 3.0.
    // length(4) secnum(1=3) source(1) numpts(4) optlen(1) opttype(1)
    // gdtnum(2=0) + template body. GDT 3.0 has 72 bytes of template.
    const size_t SEC3_HDR = 14; // up to and incl. gdtnum
    const size_t SEC3_TMPL = 72;
    const size_t SEC3 = SEC3_HDR + SEC3_TMPL;

    // Section 4 (Product Definition, template 4.0): length(4) secnum(1=4)
    // numcoord(2=0) pdtnum(2=0) + PDT 4.0 body (25 bytes typical).
    const size_t SEC4_HDR = 9;
    const size_t SEC4_TMPL = 25;
    const size_t SEC4 = SEC4_HDR + SEC4_TMPL;

    // Section 5 (Data Representation, template 5.0): length(4) secnum(1=5)
    // numpts(4) drtnum(2) + DRT 5.0 body (reference(4) binscale(2) decscale(2)
    // nbits(1) origtype(1) = 10 bytes).
    const size_t SEC5_HDR = 11;
    const size_t SEC5_TMPL = 10;
    const size_t SEC5 = SEC5_HDR + SEC5_TMPL;

    // Section 7 (Data): length(4) secnum(1=7) + packed payload.
    const size_t SEC7_HDR = 5;
    size_t sec7PayloadLen = payloadLen;
    if (sec7PayloadLen > 4096)
        sec7PayloadLen = 4096; // keep execution fast
    const size_t SEC7 = SEC7_HDR + sec7PayloadLen;

    // Section 8: "7777"
    const size_t SEC8 = 4;

    const size_t total = SEC0 + SEC1 + SEC3 + SEC4 + SEC5 + SEC7 + SEC8;

    unsigned char *msg = static_cast<unsigned char *>(malloc(total));
    if (msg == nullptr)
        return 0;
    memset(msg, 0, total);

    size_t off = 0;

    // ---- Section 0 ----
    msg[off + 0] = 'G';
    msg[off + 1] = 'R';
    msg[off + 2] = 'I';
    msg[off + 3] = 'B';
    msg[off + 4] = 0; // reserved
    msg[off + 5] = 0;
    msg[off + 6] = 0;             // discipline
    msg[off + 7] = 2;             // edition = 2
    // total length (8-byte big-endian); high 4 bytes zero
    PutU32(msg + off + 8, 0);
    PutU32(msg + off + 12, static_cast<uint32_t>(total));
    off += SEC0;

    // ---- Section 1 ----
    PutU32(msg + off + 0, static_cast<uint32_t>(SEC1));
    msg[off + 4] = 1; // section number
    // body left zero (centre, tables version, ref time, etc.)
    off += SEC1;

    // ---- Section 3 ----
    PutU32(msg + off + 0, static_cast<uint32_t>(SEC3));
    msg[off + 4] = 3;  // section number
    msg[off + 5] = 0;  // source of grid definition
    PutU32(msg + off + 6, ndpts); // number of data points (fuzzer-controlled)
    msg[off + 10] = 0; // num optional list
    msg[off + 11] = 0; // interpretation
    PutU16(msg + off + 12, 0); // grid definition template number = 3.0
    // GDT 3.0 template body (72 bytes). Put Nx at offset 30, Ny at 34
    // within the template (lat/lon grid layout). Keep most zero.
    {
        unsigned char *t = msg + off + SEC3_HDR;
        // shape of earth etc. zero
        PutU32(t + 30, Nx); // Ni
        PutU32(t + 34, Ny); // Nj
    }
    off += SEC3;

    // ---- Section 4 ----
    PutU32(msg + off + 0, static_cast<uint32_t>(SEC4));
    msg[off + 4] = 4; // section number
    PutU16(msg + off + 5, 0); // number of coordinate values
    PutU16(msg + off + 7, 0); // product definition template number = 4.0
    // PDT body zero
    off += SEC4;

    // ---- Section 5 ----
    PutU32(msg + off + 0, static_cast<uint32_t>(SEC5));
    msg[off + 4] = 5; // section number
    PutU32(msg + off + 5, ndpts); // number of data points (must match sect3)
    PutU16(msg + off + 9, idrsnum); // data representation template number
    {
        unsigned char *t = msg + off + SEC5_HDR;
        PutU32(t + 0, 0);   // reference value (IEEE float bits)
        PutU16(t + 4, 0);   // binary scale factor
        PutU16(t + 6, 0);   // decimal scale factor
        t[8] = nbits;       // number of bits per value (fuzzer-controlled)
        t[9] = 0;           // type of original field values
    }
    off += SEC5;

    // ---- Section 7 ----
    // Declared length is fuzzer-controlled so it can disagree with the
    // actual payload available; the real buffer only holds sec7PayloadLen.
    uint32_t sec7len = sec7declared;
    if (sec7len == 0)
        sec7len = static_cast<uint32_t>(SEC7);
    PutU32(msg + off + 0, sec7len);
    msg[off + 4] = 7; // section number
    if (sec7PayloadLen > 0)
        memcpy(msg + off + SEC7_HDR, payload, sec7PayloadLen);
    off += SEC7;

    // ---- Section 8 ----
    msg[off + 0] = '7';
    msg[off + 1] = '7';
    msg[off + 2] = '7';
    msg[off + 3] = '7';
    off += SEC8;

    // ---- Hand the message to GDAL's GRIB driver via in-memory file ----
    const char *vsiName = "/vsimem/grib_h7_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        vsiName, reinterpret_cast<GByte *>(msg),
        static_cast<vsi_l_offset>(total), FALSE);
    if (fp == nullptr)
    {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(
        vsiName, GDAL_OF_RASTER | GDAL_OF_READONLY,
        allowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Drive band reads too, which can route through
        // GRIBRasterBand::LoadData for later bands/subgrids.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 && nXSize <= 256 && nYSize <= 256)
            {
                double *buf = static_cast<double *>(
                    malloc(static_cast<size_t>(nXSize) * nYSize * sizeof(double)));
                if (buf != nullptr)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, nYSize,
                                 buf, nXSize, nYSize, GDT_Float64, 0, 0);
                    free(buf);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(vsiName);
    free(msg);
    return 0;
}