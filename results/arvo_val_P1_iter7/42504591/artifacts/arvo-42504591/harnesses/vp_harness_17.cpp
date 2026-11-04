#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <unistd.h>

// H2: drive parse_scalar_property<float> (ascii branch) via PLYReader::readHeader,
// a public entry point NOT exercised by the accepted harnesses (they use read()).
//
// We build an ascii PLY container ourselves:
//   ply
//   format ascii 1.0
//   element vertex N
//   property float32 x    (one or more, carved from fuzz bytes)
//   end_header
//   <ascii float tokens from fuzz payload>
//
// The declared vertex count N and the number/layout of body tokens are carved
// from the fuzz input with their full range, so the running write offset
// (vertex_count_ * point_step + vertex_offset_before_) can exceed the buffer
// that readHeader/parse sized from the header dimensions -> the same unchecked
// memcpy in vertexScalarPropertyCallback<float> is reached through the ascii
// parse_scalar_property path, from readHeader rather than read.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields explicitly (full range given to fuzzer).
  // byte0: declared vertex count (header) -- intentionally small/mismatched.
  unsigned decl_vertex = data[0];                 // 0..255
  // byte1: number of float32 properties to declare (1..8).
  unsigned n_props = (data[1] % 8u) + 1u;         // 1..8
  // bytes2..: payload for the body tokens.
  const uint8_t *payload = data + 2;
  size_t payload_len = size - 2;

  std::string ply;
  ply.reserve(128 + payload_len * 2);
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(decl_vertex);
  ply += "\n";

  static const char *names[8] = {"x", "y", "z", "nx", "ny", "nz", "a", "b"};
  for (unsigned i = 0; i < n_props; ++i) {
    ply += "property float32 ";
    ply += names[i];
    ply += "\n";
  }
  ply += "end_header\n";

  // Turn the remaining fuzz bytes into whitespace-separated ascii float tokens.
  // We synthesise a numeric token per byte so the fuzzer owns how many scalar
  // values the body yields, independent of the declared vertex count.
  for (size_t i = 0; i < payload_len; ++i) {
    ply += std::to_string((int)payload[i]);
    ply += ((payload[i] & 1u) ? "\n" : " ");
  }
  ply += "\n";

  // Write to a temp file (readHeader takes a filename) and drive the public
  // readHeader entry point directly -- distinct from the accepted harnesses
  // which call read().
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/ply_h2_%d", (int)getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(ply.data(), 1, ply.size(), fp);
  fclose(fp);

  pcl::PCLPointCloud2 cloud;
  pcl::PLYReader reader;
  Eigen::Vector4f origin = Eigen::Vector4f::Zero();
  Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
  int ply_version = 0;
  int data_type = 0;
  unsigned int data_idx = 0;

  reader.readHeader(filename, cloud, origin, orientation,
                    ply_version, data_type, data_idx, /*offset=*/0);

  unlink(filename);
  return 0;
}