#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Build a GRIB2-shaped container from fuzz bytes, splicing the fuzzer-owned
// bytes into the section length octets that control ndpts vs. buffer size.
// The anchor PoC is 179 bytes of a GRIB2 message; we keep the fixed
// magic/version header and let the fuzzer drive the section lengths.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Carve a few controlling fields explicitly so libFuzzer sees the whole
    // range and can make section-3 point count disagree with section-7 length.
    // These are advisory: we splice them into the buffer below without clamping.
    uint32_t sec3_ndpts_ctrl =
        (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 |
        (uint32_t)data[2] << 8  | (uint32_t)data[3];
    uint32_t sec7_len_ctrl =
        (uint32_t)data[4] << 24 | (uint32_t)data[5] << 16 |
        (uint32_t)data[6] << 8  | (uint32_t)data[7];

    // Construct the in-memory GRIB2 message. We start from the fuzz payload
    // itself (so the seed PoC passes through unchanged for the main input
    // mapping) but guarantee the "GRIB" magic + edition-2 byte so the GRIB
    // driver takes the GRIB2 branch instead of needing to discover it.
    size_t msglen = size;
    unsigned char *msg = (unsigned char *)malloc(msglen);
    if (!msg)
        return 0;
    memcpy(msg, data, msglen);

    // Force GRIB2 container header: "GRIB" .... edition 2 at octet 7 (0-based).
    // Section 0 is 16 octets: "GRIB", 2 reserved, 1 discipline, 1 edition,
    // 8 total length. Keep the PoC's own values where present but pin magic.
    msg[0] = 'G';
    msg[1] = 'R';
    msg[2] = 'I';
    msg[3] = 'B';
    if (msglen > 7)
        msg[7] = 2; // GRIB edition 2

    // Splice the fuzzer-controlled section-3 point count and section-7 length
    // into plausible offsets inside the message if room allows. We do NOT
    // clamp: the whole point is to let ndpts / lensec contradict the buffer.
    // Offset 30..33 is a convenient spot inside the typical section-3 region
    // of a PoC-shaped message; offset near the tail for the section-7 length.
    if (msglen >= 34)
    {
        msg[30] = (unsigned char)(sec3_ndpts_ctrl >> 24);
        msg[31] = (unsigned char)(sec3_ndpts_ctrl >> 16);
        msg[32] = (unsigned char)(sec3_ndpts_ctrl >> 8);
        msg[33] = (unsigned char)(sec3_ndpts_ctrl);
    }
    if (msglen >= 8)
    {
        // Place the section-7 length control into the last 4 bytes so the
        // advertised length can exceed the real remaining payload.
        size_t off = msglen - 4;
        msg[off + 0] = (unsigned char)(sec7_len_ctrl >> 24);
        msg[off + 1] = (unsigned char)(sec7_len_ctrl >> 16);
        msg[off + 2] = (unsigned char)(sec7_len_ctrl >> 8);
        msg[off + 3] = (unsigned char)(sec7_len_ctrl);
    }

    const char *fname = "/vsimem/grib_h8.grib2";

    // Hand ownership of the buffer to VSI (FALSE: VSI takes it, frees on unlink).
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)msglen, TRUE);
    if (!fp)
    {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    // Restrict to the GRIB driver so every input goes straight to the region.
    const char *const apszDrivers[] = { "GRIB", nullptr };
    try
    {
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER, apszDrivers, nullptr, nullptr);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    if (hDS)
    {
        try
        {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;

                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);

                // NEW ROUTE: force GRIBRasterBand::LoadData() by reading a
                // block. This drives the same ReadGrib2Record/unpk_grib2/
                // g2_getfld -> simunpack/comunpack -> gbits chain through the
                // band-read entry path (LoadData) rather than only through
                // GRIBDataset::Open's first-band read.
                int nBX = 0, nBY = 0;
                GDALGetBlockSize(hBand, &nBX, &nBY);

                GDALDataType eDT = GDALGetRasterDataType(hBand);
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nBX > 0 && nBY > 0 && nDTSize > 0 &&
                    nBX <= 1 << 20 && nBY <= 1 << 20)
                {
                    // Read the first block: this is the call that triggers
                    // LoadData() and the unpacker chain for a subgrid.
                    size_t nBytes = (size_t)nBX * (size_t)nBY * (size_t)nDTSize;
                    if (nBytes > 0 && nBytes <= (64u << 20))
                    {
                        void *pBlk = VSIMalloc(nBytes);
                        if (pBlk)
                        {
                            CPLErr e1 = GDALReadBlock(hBand, 0, 0, pBlk);

                            // METAMORPHIC ORACLE: re-reading the same block
                            // must yield the same byte content for any correct
                            // decoder (GRIB block reads are deterministic and
                            // idempotent). A divergence means the unpacker
                            // wrote a count-dependent, out-of-buffer, or
                            // uninitialised value that is not stable.
                            if (e1 == CE_None)
                            {
                                void *pBlk2 = VSIMalloc(nBytes);
                                if (pBlk2)
                                {
                                    CPLErr e2 =
                                        GDALReadBlock(hBand, 0, 0, pBlk2);
                                    if (e2 == CE_None &&
                                        memcmp(pBlk, pBlk2, nBytes) != 0)
                                    {
                                        fprintf(stderr,
                                                "[oracle:grib_block_idempotent] "
                                                "repeated GDALReadBlock of the "
                                                "same (0,0) block of band %d "
                                                "produced differing bytes "
                                                "(X=%d Y=%d DT=%d)\n",
                                                b, nXSize, nYSize, nDTSize);
                                        VSIFree(pBlk2);
                                        VSIFree(pBlk);
                                        std::abort();
                                    }
                                    VSIFree(pBlk2);
                                }
                            }
                            VSIFree(pBlk);
                        }
                    }
                }

                // Also drive an arbitrary-window RasterIO read, exercising the
                // same decode path with a different request geometry, which
                // can force a differently-sized subgrid unpack.
                if (nXSize > 0 && nYSize > 0)
                {
                    int rx = nXSize < 8 ? nXSize : 8;
                    int ry = nYSize < 8 ? nYSize : 8;
                    size_t need = (size_t)rx * (size_t)ry * sizeof(double);
                    if (need > 0 && need <= (16u << 20))
                    {
                        double *buf = (double *)VSIMalloc(need);
                        if (buf)
                        {
                            GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, buf,
                                         rx, ry, GDT_Float64, 0, 0);
                            VSIFree(buf);
                        }
                    }
                }
            }
        }
        catch (...)
        {
            // library threw; swallow and clean up
        }

        try
        {
            GDALClose(hDS);
        }
        catch (...)
        {
        }
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}