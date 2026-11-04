#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H6: diffuse_* color naming dialect + mixed red/diffuse_red/alpha property sets.
//
// Root cause: amendProperty("rgb","rgba",UINT32) is called from the uchar
// scalarPropertyDefinitionCallback whenever a vertex declares a color/alpha
// property. It assumes an "rgb" field was already appended. The uchar vertex
// branch handles several names (red/green/blue, diffuse_red/.../diffuse_blue,
// alpha, intensity). diffuse_red appends rgb too, and red + diffuse_red append
// rgb twice, so amendProperty only renames the last copy -> inconsistent
// offsets, and an alpha without a preceding color appends no rgb -> OOB read.
//
// Route NOT used by the accepted harnesses: this one goes through
// pcl::PLYReader::readHeader() directly (header-only parse) in addition to a
// full read(), so execution enters parse_scalar_property_definition via the
// readHeader public entry point rather than only read().
//
// We build a well-formed PLY container in the harness and let the fuzzer own
// the per-vertex color property declarations, choosing among the diffuse_*
// dialect / red / alpha combinations.

static const char *kColorProps[] = {
  "property uchar red\n",
  "property uchar green\n",
  "property uchar blue\n",
  "property uchar diffuse_red\n",
  "property uchar diffuse_green\n",
  "property uchar diffuse_blue\n",
  "property uchar alpha\n",
  "property uchar intensity\n",
};
static const int kNumColorProps = 8;

static const char *kFormats[] = {
  "format ascii 1.0\n",
  "format binary_little_endian 1.0\n",
  "format binary_big_endian 1.0\n",
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve the controlling fields explicitly from the leading bytes, giving the
  // fuzzer the whole range (no clamping to "safe" values):
  //   byte 0: format selector
  //   byte 1: vertex count (small, but fuzzer can push it up)
  //   byte 2: number of color property lines to emit (0..) 
  //   byte 3..: each byte selects one color property (may repeat/duplicate,
  //             e.g. red then diffuse_red, or alpha without any color).
  unsigned fmt = data[0] % 3;
  unsigned vcount = data[1];                 // trusted vertex count -> drives body size
  unsigned nprops = data[2] & 0x1f;          // up to 31 property lines

  std::string header;
  header += "ply\n";
  header += kFormats[fmt];
  header += "element vertex ";
  {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u\n", vcount);
    header += buf;
  }

  // Emit the fuzzer-selected color property declarations. The order and
  // multiplicity (red + diffuse_red, double alpha, blue-without-red, etc.) are
  // entirely controlled by the input bytes.
  size_t selOff = 3;
  unsigned emitted = 0;
  for (unsigned i = 0; i < nprops; ++i) {
    size_t idx = selOff + i;
    unsigned sel;
    if (idx < size)
      sel = data[idx] % kNumColorProps;
    else
      sel = (i * 2654435761u) % kNumColorProps; // deterministic fill
    header += kColorProps[sel];
    ++emitted;
  }
  // Guarantee at least one property so the element is non-trivial.
  if (emitted == 0)
    header += kColorProps[(data[3 % size]) % kNumColorProps];

  header += "end_header\n";

  // Body: splice the remaining fuzz bytes in as the vertex payload so the
  // per-vertex color/alpha callbacks (which use definition-time offsets) run
  // against attacker-controlled data for binary formats, and give ascii a
  // plausible stream of tokens.
  std::string body;
  size_t bodyOff = selOff + nprops;
  if (bodyOff < size) {
    body.assign(reinterpret_cast<const char *>(data + bodyOff), size - bodyOff);
  }
  if (fmt == 0) {
    // ascii: make sure there is whitespace-separated numeric-ish content.
    if (body.empty())
      body = "255 128 64 32\n";
    body += "\n";
  }

  std::string ply = header + body;

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h6.%d", getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(ply.data(), 1, ply.size(), fp);
  std::fclose(fp);

  // NEW ROUTE: drive the same bytes through readHeader() first (header-only
  // parse enters parse_scalar_property_definition via a different public entry
  // point than read()). This exercises the diffuse_*/alpha definition dialect
  // without the body stage.
  {
    pcl::PCLPointCloud2 cloud_hdr;
    pcl::PLYReader reader_hdr;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader_hdr.readHeader(filename, cloud_hdr, origin, orientation,
                          ply_version, data_type, data_idx);
  }

  // Then the full read(), which also runs the per-vertex color/alpha callbacks
  // against the body — reproducing the anchored path, now reachable only if the
  // header stage above did not already fault.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  unlink(filename);
  return 0;
}