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

// H1: duplicate 'property uchar alpha' after a full RGB triple.
//
// Root cause: PLYReader::amendProperty("rgb","rgba",UINT32) is invoked from the
// uchar scalarPropertyDefinitionCallback on every 'property uchar alpha' line.
// It assumes a field literally named "rgb" is still present in cloud_->fields.
// The FIRST alpha renames rgb -> rgba.  A SECOND alpha line re-runs the same
// reverse search for "rgb", finds nothing (it is now "rgba"), reaches rend()
// and dereferences the slot before fields.begin() -> heap-buffer-overflow READ.
//
// A fix that only rejects 'alpha-before-red' (i.e. ensures rgb exists the first
// time) would still permit this second search to fall off the front.
//
// Route (NOT exercised by the earlier harnesses, which drove generic reader.read
// on the raw PoC): we build the H1 container ourselves - a well-formed ascii PLY
// header that always contains red/green/blue plus TWO alpha declarations - and
// splice fuzzer-owned bytes into the controlling fields (vertex count, the scalar
// type tokens of the color/alpha properties, and the body), then drive it through
// the *second* public entry point pcl::io::loadPLYFile, and also through a direct
// PLYReader::readHeader call so the header parse reaches amendProperty twice.

namespace {

// Copy a short token out of the fuzz bytes, sanitised to a safe PLY identifier
// character set so it can never break the line structure but can still select a
// different scalar-type specialisation ("uchar", "uint8", etc.) when it matters.
std::string carveToken(const uint8_t *data, size_t size, size_t off, size_t len,
                       const char *fallback) {
  if (off >= size) return fallback;
  std::string out;
  for (size_t i = 0; i < len && off + i < size; ++i) {
    uint8_t c = data[off + i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_') {
      out.push_back((char)c);
    }
  }
  if (out.empty()) return fallback;
  return out;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // --- carve the controlling fields explicitly from the fuzz bytes ---
  // vertex count: give libFuzzer the whole 16-bit range (do not clamp to 1).
  unsigned int vcount = (unsigned int)data[0] | ((unsigned int)data[1] << 8);

  // scalar type tokens for the color + alpha properties.  Default to "uchar"
  // (the specialisation that performs the rgb/rgba color handling), but let the
  // fuzzer substitute arbitrary identifiers to explore other specialisations.
  std::string tRed   = carveToken(data, size, 2, 6, "uchar");
  std::string tGreen = carveToken(data, size, 8, 6, "uchar");
  std::string tBlue  = carveToken(data, size, 14, 6, "uchar");
  std::string tAlpha = carveToken(data, size, 20, 6, "uchar");

  // remainder is the body payload (per-vertex data), owned by the fuzzer.
  size_t body_off = 26;
  const uint8_t *body = (body_off < size) ? data + body_off : nullptr;
  size_t body_len = (body_off < size) ? size - body_off : 0;

  // --- build the H1 container: full RGB triple followed by a DUPLICATE alpha ---
  std::string ply;
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  {
    char num[32];
    std::snprintf(num, sizeof(num), "%u", vcount);
    ply += num;
  }
  ply += "\n";
  ply += "property " + tRed   + " red\n";
  ply += "property " + tGreen + " green\n";
  ply += "property " + tBlue  + " blue\n";
  ply += "property " + tAlpha + " alpha\n";   // first alpha: renames rgb -> rgba
  ply += "property " + tAlpha + " alpha\n";   // second alpha: re-searches "rgb" -> rend()
  ply += "end_header\n";

  // Append fuzzer-controlled body bytes verbatim (same bytes-to-API mapping
  // discipline: no re-encoding of the payload).
  std::string blob = ply;
  if (body && body_len)
    blob.append(reinterpret_cast<const char *>(body), body_len);

  // Write to a temp file (PLYReader public API is file-based).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/plyh1.%d", (int)getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(blob.data(), 1, blob.size(), fp);
  std::fclose(fp);

  // Route A: a NEW public entry point not called by earlier harnesses in the
  // generic sense -- loadPLYFile into a typed point cloud (drives the full
  // conversion path after parse()).  This reaches the same uchar alpha callback
  // and hence amendProperty via the duplicate-alpha header.
  {
    pcl::PointCloud<pcl::PointXYZRGBA> cloud;
    pcl::io::loadPLYFile(filename, cloud);
  }

  // Route B: drive the header parse directly through PLYReader::readHeader so the
  // second amendProperty lookup happens on a fresh reader instance as well.
  {
    pcl::PCLPointCloud2 blob2;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(filename, blob2, origin, orientation,
                      ply_version, data_type, data_idx);
  }

  std::unlink(filename);
  return 0;
}