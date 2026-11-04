#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

static bool writeFile(const char *fn, const uint8_t *d, size_t n) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return false;
  if (n) fwrite(d, n, 1, fp);
  fclose(fp);
  return true;
}

static bool hasField(const pcl::PCLPointCloud2 &c, const char *name) {
  for (const auto &f : c.fields)
    if (f.name == name) return true;
  return false;
}

// Invariant any correct reader must satisfy on success.
static void checkCloud(const pcl::PCLPointCloud2 &c, const char *tag) {
  uint64_t need = static_cast<uint64_t>(c.point_step) *
                  static_cast<uint64_t>(c.width) *
                  static_cast<uint64_t>(c.height);
  if (need > c.data.size()) {
    fprintf(stderr,
            "[oracle:ply-color-undersized-%s] point_step*width*height=%llu "
            "> data.size()=%zu\n",
            tag, (unsigned long long)need, c.data.size());
    std::abort();
  }
  // row_step must be consistent with point_step*width.
  uint64_t rowExpect = static_cast<uint64_t>(c.point_step) *
                       static_cast<uint64_t>(c.width);
  if (c.row_step && static_cast<uint64_t>(c.row_step) < rowExpect) {
    fprintf(stderr,
            "[oracle:ply-color-rowstep-%s] row_step=%u < point_step*width=%llu\n",
            tag, c.row_step, (unsigned long long)rowExpect);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a vertex count from the first two fuzz bytes; give the fuzzer the
  // whole range (no clamping to "safe" values). This count drives the
  // header-sized allocation while the body token count drives the writes.
  uint32_t vcount = 0;
  const uint8_t *body = data;
  size_t bodyLen = size;
  if (size >= 2) {
    vcount = static_cast<uint32_t>(data[0]) |
             (static_cast<uint32_t>(data[1]) << 8);
    body = data + 2;
    bodyLen = size - 2;
  }

  // Build an ASCII PLY whose vertex element uses integer/color scalar
  // properties (uchar / int). This routes into the vertexColorScalarProperty /
  // intensity style callbacks (H4) rather than the float path of the PoC.
  // The fuzz bytes become the data-body tokens, so the NUMBER of parsed
  // tokens is fuzzer-controlled and can exceed vcount * properties.
  std::string ply;
  ply.reserve(bodyLen + 256);
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  {
    char hdr[128];
    snprintf(hdr, sizeof(hdr), "element vertex %u\n", vcount);
    ply += hdr;
  }
  ply += "property uchar red\n";
  ply += "property uchar green\n";
  ply += "property uchar blue\n";
  ply += "property int intensity\n";
  ply += "end_header\n";
  // Splice the raw fuzz bytes as the body. They are parsed as whitespace-
  // separated integer tokens; the parser invokes the color/intensity scalar
  // callbacks for each token without bounding against the allocation.
  ply.append(reinterpret_cast<const char *>(body), bodyLen);

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/plyfz_color.%d", (int)getpid());
  if (!writeFile(filename, reinterpret_cast<const uint8_t *>(ply.data()),
                 ply.size()))
    return 0;

  // Route A: full read() — allocates from header dims then re-walks body,
  // reaching the integer/color vertex scalar callbacks (the H4 variant path).
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    int ret = reader.read(filename, cloud);
    if (ret == 0) {
      // Only meaningful to check on a successful parse.
      if (hasField(cloud, "red") || hasField(cloud, "intensity"))
        checkCloud(cloud, "read");
    }
  }

  // Route B: readHeader() alone — exercises the header/parse chain into
  // console::parse and the same scalar-property callback registration, a
  // distinct public entry point from read().
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orient = Eigen::Quaternionf::Identity();
    int ply_version = 0, data_type = 0;
    unsigned int data_idx = 0;
    int hret = reader.readHeader(filename, cloud, origin, orient, ply_version,
                                 data_type, data_idx, 0);
    if (hret == 0)
      checkCloud(cloud, "header");
  }

  unlink(filename);
  return 0;
}