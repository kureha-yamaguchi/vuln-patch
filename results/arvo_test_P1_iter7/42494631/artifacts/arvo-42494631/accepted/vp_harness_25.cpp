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
// amendProperty("rgb","rgba",UINT32) is invoked for every 'property uchar
// alpha' line in a vertex element. The first alpha renames the appended "rgb"
// field to "rgba"; a second alpha line again searches cloud_->fields for a
// field named "rgb", finds none (it is now "rgba"), runs the reverse iterator
// to rend() and dereferences the slot before begin() -> heap-buffer-overflow.
//
// ROUTE: we build a valid PLY header that contains red/green/blue plus two (or
// more) alpha declarations, then splice the fuzz bytes into the mutable fields
// (vertex count, element name length, extra property lines, and the body). This
// enters pcl::PLYReader::parse -> parse_scalar_property_definition<uchar> ->
// scalarPropertyDefinitionCallback<uchar> -> amendProperty along a path shaped
// around the duplicate-alpha variant, distinct from the recorded PoC's
// single-alpha path. We drive the parse through readHeader() (a public entry
// point not called by the accepted harnesses) rather than read().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a few controlling bytes from the front of the fuzz input, then let
  // the remainder be free-form header/body text spliced into the container.
  // Give the fuzzer the full range of these controlling fields.

  // Vertex count (ascii-rendered). Full 16-bit range from the input.
  unsigned vcount = 1;
  if (size >= 2) {
    vcount = static_cast<unsigned>(data[0]) | (static_cast<unsigned>(data[1]) << 8);
  }

  // Number of alpha declarations to append (>= 2 to exercise the H1 variant).
  unsigned nalpha = 2;
  if (size >= 3) {
    nalpha = 2u + (static_cast<unsigned>(data[2]) & 0x7u); // 2..9
  }

  const uint8_t *payload = data;
  size_t payload_len = size;
  if (size >= 3) {
    payload += 3;
    payload_len -= 3;
  }

  // Build the PLY container with the H1 shape baked in.
  std::string ply;
  ply.reserve(256 + payload_len);
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  {
    char num[32];
    std::snprintf(num, sizeof(num), "%u", vcount);
    ply += num;
  }
  ply += "\n";
  // Full RGB triple so that an "rgb" field gets appended once.
  ply += "property uchar red\n";
  ply += "property uchar green\n";
  ply += "property uchar blue\n";
  // Duplicate alpha declarations: each re-runs amendProperty's rgb->rgba search.
  for (unsigned i = 0; i < nalpha; ++i)
    ply += "property uchar alpha\n";

  // Splice the fuzz-owned bytes as additional header/property lines. These are
  // emitted verbatim so mutations can introduce extra properties, elements,
  // whitespace or malformed directives before end_header.
  if (payload_len) {
    ply.append(reinterpret_cast<const char *>(payload), payload_len);
    ply += "\n";
  }

  ply += "end_header\n";

  // Minimal ascii body: emit a handful of RGBA-ish rows so that any per-vertex
  // callbacks that fire have something to read. The header parse (where H1
  // crashes) happens before the body is consumed, so this is just padding.
  for (unsigned i = 0; i < 4; ++i)
    ply += "0 0 0 255\n";

  // Write to a temp file (PLYReader public entry points take a filename).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/ply_h1.%d", getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(ply.data(), 1, ply.size(), fp);
  std::fclose(fp);

  // Drive the parse through readHeader() -- a public entry point not exercised
  // by the accepted harnesses -- which calls parse() and thus reaches the uchar
  // scalarPropertyDefinitionCallback / amendProperty for every alpha line.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int file_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    reader.readHeader(filename, cloud_blob, origin, orientation,
                      file_version, data_type, data_idx, 0);
  }

  // Also exercise the full read() path on the same container so that, on a
  // fixed build where the header parse no longer faults, the per-vertex color /
  // alpha callbacks run against the recorded offsets.
  {
    pcl::PCLPointCloud2 cloud_blob2;
    pcl::PLYReader reader2;
    reader2.read(filename, cloud_blob2);
  }

  unlink(filename);
  return 0;
}