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

// H3: drive PLYReader into vertexScalarPropertyCallback<double> by declaring
// 'property float64 x' vertex properties.  The header-declared vertex count is
// carved from the fuzz bytes and left fully fuzzer-controlled, while the scalar
// token stream is appended from the remaining payload so the number of parsed
// double values can exceed vertex_count * point_step and overflow cloud_->data.
//
// New route vs. existing harnesses:
//   * uses readHeader() + the separately-driven parse() public entry point
//     (pcl::PLYReader::parse) rather than only read();
//   * forces the float64 (double) template instantiation of the callback, a
//     path no accepted harness exercises.

static void write_file(const char *fn, const std::string &s) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return;
  if (!s.empty())
    fwrite(s.data(), 1, s.size(), fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve the declared vertex count straight from the fuzz bytes; do NOT clamp
  // it to a "safe" relationship with the payload -- that mismatch is the bug.
  uint32_t declared =
      (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  // Keep allocation bounded so the harness itself stays fast/doesn't OOM on the
  // fixed build, but still allow a wide range so the mismatch can go both ways.
  declared %= 4096u;

  // How many float64 properties to declare (1..4), carved from a byte.
  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;

  unsigned nprops = 1;
  if (payload_size > 0) {
    nprops = 1u + (payload[0] % 4u);
    payload++;
    payload_size--;
  }

  static const char *names[4] = {"x", "y", "z", "intensity"};

  // Build an ascii PLY header declaring float64 vertex properties so that
  // scalarPropertyDefinitionCallback<double> binds vertexScalarPropertyCallback<double>.
  std::string ply;
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "element vertex ";
  ply += std::to_string(declared);
  ply += "\n";
  for (unsigned i = 0; i < nprops; ++i) {
    ply += "property float64 ";
    ply += names[i];
    ply += "\n";
  }
  ply += "end_header\n";

  // Append the fuzz payload verbatim as the token body.  The fuzzer owns how
  // many whitespace-separated double tokens appear; more tokens than
  // declared*nprops drives writes past the allocation in the <double> callback.
  // Also append some well-formed doubles to help reach the callback deterministically.
  ply.append(reinterpret_cast<const char *>(payload), payload_size);
  ply += "\n";
  // Seed a generous run of valid tokens so parsing actually invokes the callback
  // many times even if the raw payload is garbage.
  for (unsigned i = 0; i < nprops * 8u + 8u; ++i)
    ply += "1.5 ";
  ply += "\n";

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h3.%d", (int)getpid());
  write_file(filename, ply);

  // Route 1: drive the header parse via readHeader (public entry point),
  // which runs the full ply_parser over the body including the double scalar
  // property callbacks.
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0, data_type = 0, data_idx = 0;
    unsigned int off = 0;
    reader.readHeader(filename, cloud, origin, orientation, file_version,
                      data_type, off, 0);
  }

  // Route 2: full read() path (re-walks body after header allocation) through
  // the double callback instantiation.
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(filename, cloud);
  }

  unlink(filename);
  return 0;
}