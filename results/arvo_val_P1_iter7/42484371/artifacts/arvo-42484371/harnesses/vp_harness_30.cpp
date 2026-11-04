#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

static void write_vsimem(const char* name, const void* buf, size_t len)
{
    VSILFILE* fp = VSIFOpenL(name, "wb");
    if (!fp) return;
    if (len) VSIFWriteL(buf, 1, len, fp);
    VSIFCloseL(fp);
}

static void init_once()
{
    static bool done = false;
    if (done) return;
    done = true;
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size < 16)
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Carve controlling geometry fields explicitly from the first bytes,
    // giving the fuzzer the full range (do NOT clamp to safe values).
    // These fields set the MRF container geometry which, per the root cause
    // (H9/H5), is trusted against the embedded LERC2 header geometry.
    int rawW = (int)(data[0] | (data[1] << 8));
    int rawH = (int)(data[2] | (data[3] << 8));

    // Keep allocations bounded so the harness stays fast and does not OOM on
    // its own; but let the MRF-vs-LERC geometry disagree, which is the point.
    int w = rawW & 0x3ff;   // 0..1023
    int h = rawH & 0x3ff;   // 0..1023
    if (w < 1) w = 1;
    if (h < 1) h = 1;

    // Block size also controls the per-block decode buffer sizing. Let it be
    // carved so MRF pagesize and LERC header tile geometry can disagree.
    int bx = (int)(data[4] & 0x7f);
    int by = (int)(data[5] & 0x7f);
    if (bx < 1) bx = w;
    if (by < 1) by = h;

    // Unique names per input to avoid cross-input state in /vsimem.
    static unsigned long counter = 0;
    counter++;
    char szData[128], szIdx[128], szMrf[128], szVrt[128];
    snprintf(szData, sizeof(szData), "/vsimem/lerc_%lu.lrc", counter);
    snprintf(szIdx,  sizeof(szIdx),  "/vsimem/lerc_%lu.idx", counter);
    snprintf(szMrf,  sizeof(szMrf),  "/vsimem/lerc_%lu.mrf", counter);
    snprintf(szVrt,  sizeof(szVrt),  "/vsimem/lerc_%lu.vrt", counter);

    // ---- Data file: the raw fuzz bytes verbatim (the anchor). ----
    // This is the LERC2 blob that LERC_Band::Decompress will feed into
    // Lerc2::Decode -> ReadTiles -> ReadTile exactly as the reference harness
    // feeds the PoC. VSIFWriteL copies into the vsimem file, so no ownership
    // issue (no borrowed scoped buffer).
    write_vsimem(szData, data, size);

    // ---- Index file: single tile pointing at offset 0, size = blob size. ----
    // MRF index entries are 16 bytes: big-endian GUIntBig offset, then
    // big-endian GUIntBig size. One tile at offset 0 covering the whole blob.
    unsigned char idx[16];
    GUIntBig off = 0;
    GUIntBig sz = (GUIntBig)size;
    for (int i = 0; i < 8; i++) idx[7 - i]  = (unsigned char)((off >> (8 * i)) & 0xff);
    for (int i = 0; i < 8; i++) idx[15 - i] = (unsigned char)((sz  >> (8 * i)) & 0xff);
    write_vsimem(szIdx, idx, sizeof(idx));

    // ---- MRF descriptor: LERC compression, geometry carved from fuzz bytes.
    // The MRF page geometry (w/h/bx/by) is carved from the input and is NOT
    // forced to agree with the embedded LERC2 header geometry; that mismatch
    // is exactly the H5/H9 assumption under test.
    {
        std::string mrf;
        char tmp[512];
        mrf += "<MRF_META>\n";
        mrf += "  <Raster>\n";
        snprintf(tmp, sizeof(tmp), "    <Size x=\"%d\" y=\"%d\" c=\"1\"/>\n", w, h);
        mrf += tmp;
        mrf += "    <Compression>LERC</Compression>\n";
        mrf += "    <DataType>Byte</DataType>\n";
        snprintf(tmp, sizeof(tmp), "    <PageSize x=\"%d\" y=\"%d\" c=\"1\"/>\n", bx, by);
        mrf += tmp;
        mrf += "  </Raster>\n";
        mrf += "  <Rsets model=\"uniform\"/>\n";
        mrf += "  <GeoTags>\n";
        mrf += "    <BoundingBox minx=\"0\" miny=\"0\" maxx=\"1\" maxy=\"1\"/>\n";
        mrf += "  </GeoTags>\n";
        mrf += "  <DataValues NoData=\"0\"/>\n";
        mrf += "  <CachedSource>\n";
        mrf += "  </CachedSource>\n";
        snprintf(tmp, sizeof(tmp), "  <DataFile>%s</DataFile>\n", szData);
        mrf += tmp;
        snprintf(tmp, sizeof(tmp), "  <IndexFile>%s</IndexFile>\n", szIdx);
        mrf += tmp;
        mrf += "</MRF_META>\n";
        write_vsimem(szMrf, mrf.data(), mrf.size());
    }

    // ---- First route: open the MRF directly and checksum (crash-frame path).
    GDALDatasetH hDS = GDALOpen(szMrf, GA_ReadOnly);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand)
            {
                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if (xs > 1024) xs = 1024;
                if (ys > 1024) ys = 1024;
                if (xs > 0 && ys > 0)
                    GDALChecksumImage(hBand, 0, 0, xs, ys);
            }
        }
        GDALClose(hDS);
    }

    // ---- Second route (H9): wrap the MRF in a warped VRT and drive the same
    // bytes through VRTWarpedDataset::ProcessBlock -> WarpRegionToBuffer ->
    // source IReadBlock -> LERC decode. The VRT geometry / block sizes are a
    // separate public entry into the same decode-into-fixed-buffer region.
    {
        std::string vrt;
        char tmp[1024];
        // VRTWarpedDataset wrapping the MRF source.
        vrt += "<VRTDataset rasterXSize=\"";
        snprintf(tmp, sizeof(tmp), "%d", w);
        vrt += tmp;
        vrt += "\" rasterYSize=\"";
        snprintf(tmp, sizeof(tmp), "%d", h);
        vrt += tmp;
        vrt += "\" subClass=\"VRTWarpedDataset\">\n";

        // Block size carved from fuzz bytes: this is the VRT-controlled
        // nReqXSize/nReqYSize feeding CreateDestinationBuffer in ProcessBlock.
        snprintf(tmp, sizeof(tmp),
                 "  <BlockXSize>%d</BlockXSize>\n  <BlockYSize>%d</BlockYSize>\n",
                 bx, by);
        vrt += tmp;

        vrt += "  <VRTRasterBand dataType=\"Byte\" band=\"1\" "
               "subClass=\"VRTWarpedRasterBand\"/>\n";

        vrt += "  <GDALWarpOptions>\n";
        vrt += "    <WarpMemoryLimit>6.7e+07</WarpMemoryLimit>\n";
        vrt += "    <ResampleAlg>NearestNeighbour</ResampleAlg>\n";
        vrt += "    <WorkingDataType>Byte</WorkingDataType>\n";
        snprintf(tmp, sizeof(tmp),
                 "    <SourceDataset relativeToVRT=\"0\">%s</SourceDataset>\n",
                 szMrf);
        vrt += tmp;
        vrt += "    <Transformer>\n";
        vrt += "      <ApproxTransformer>\n";
        vrt += "        <MaxError>0.125</MaxError>\n";
        vrt += "        <BaseTransformer>\n";
        vrt += "          <GenImgProjTransformer>\n";
        vrt += "            <SrcGeoTransform>0,1,0,0,0,1</SrcGeoTransform>\n";
        vrt += "            <SrcInvGeoTransform>0,1,0,0,0,1</SrcInvGeoTransform>\n";
        vrt += "            <DstGeoTransform>0,1,0,0,0,1</DstGeoTransform>\n";
        vrt += "            <DstInvGeoTransform>0,1,0,0,0,1</DstInvGeoTransform>\n";
        vrt += "          </GenImgProjTransformer>\n";
        vrt += "        </BaseTransformer>\n";
        vrt += "      </ApproxTransformer>\n";
        vrt += "    </Transformer>\n";
        vrt += "    <BandList>\n";
        vrt += "      <BandMapping src=\"1\" dst=\"1\"/>\n";
        vrt += "    </BandList>\n";
        vrt += "  </GDALWarpOptions>\n";
        vrt += "</VRTDataset>\n";

        write_vsimem(szVrt, vrt.data(), vrt.size());

        GDALDatasetH hVRT = GDALOpen(szVrt, GA_ReadOnly);
        if (hVRT)
        {
            int nBands = GDALGetRasterCount(hVRT);
            if (nBands > 0)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hVRT, 1);
                if (hBand)
                {
                    int xs = GDALGetRasterXSize(hVRT);
                    int ys = GDALGetRasterYSize(hVRT);
                    if (xs > 1024) xs = 1024;
                    if (ys > 1024) ys = 1024;
                    if (xs > 0 && ys > 0)
                        GDALChecksumImage(hBand, 0, 0, xs, ys);
                }
            }
            GDALClose(hVRT);
        }
    }

    // Clean up vsimem files (nothing is still owned by an open dataset here).
    VSIUnlink(szVrt);
    VSIUnlink(szMrf);
    VSIUnlink(szIdx);
    VSIUnlink(szData);

    CPLPopErrorHandler();
    return 0;
}