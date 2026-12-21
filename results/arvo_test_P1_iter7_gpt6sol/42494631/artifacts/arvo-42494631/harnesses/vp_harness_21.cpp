#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

namespace {

void ReadHeaderFromBytes(const uint8_t* bytes, size_t size,
                         const char* filename) {
  FILE* fp = std::fopen(filename, "wb");
  if (!fp)
    return;

  const bool written = size == 0 || std::fwrite(bytes, size, 1, fp) == 1;
  std::fclose(fp);
  if (!written) {
    unlink(filename);
    return;
  }

  pcl::PCLPointCloud2 cloud;
  pcl::PLYReader reader;
  Eigen::Vector4f origin;
  Eigen::Quaternionf orientation;
  int version = 0;
  int data_type = 0;
  unsigned int data_index = 0;
  reader.readHeader(filename, cloud, origin, orientation,
                    version, data_type, data_index, 0);
  unlink(filename);
}

std::string PropertyName(const uint8_t* data, size_t size) {
  std::string name;
  const size_t length = 1 + data[5] % 24;
  for (size_t i = 0; i < length && i + 6 < size; ++i) {
    const unsigned char c = data[i + 6];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_')
      name.push_back(static_cast<char>(c));
    else
      name.push_back('_');
  }
  return name.empty() ? "other" : name;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6 || size > 16384)
    return 0;

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

  // Each trial puts a different uchar color property first. In particular,
  // its definition need not have a previously created color field to amend.
  const char* const colors[] = {"alpha", "green", "blue", "red"};
  const char* const types[] = {
      "char", "uchar", "short", "ushort", "int", "uint", "float", "double"};
  const std::string fuzz_name = PropertyName(data, size);
  const unsigned int vertex_count = data[2] & 3;

  for (unsigned int trial = 0; trial < 4; ++trial) {
    const char* color = colors[(static_cast<unsigned int>(data[0]) + trial) % 4];
    const bool extra = (data[3] & 2) != 0;
    const bool extra_first = (data[4] & 1) != 0;
    const char* extra_type = types[data[(5 + trial) % size] % 8];

    std::string ply = "ply\nformat ascii 1.0\nelement vertex ";
    ply += std::to_string(vertex_count);
    ply += '\n';

    const std::string extra_declaration =
        std::string("property ") + extra_type + " " + fuzz_name + "\n";
    if (extra && extra_first)
      ply += extra_declaration;
    ply += "property uchar ";
    ply += color;
    ply += '\n';
    if (extra && !extra_first)
      ply += extra_declaration;
    ply += "end_header\n";

    for (unsigned int vertex = 0; vertex < vertex_count; ++vertex)
      ply += extra ? "0 0\n" : "0\n";

    ReadHeaderFromBytes(reinterpret_cast<const uint8_t*>(ply.data()),
                        ply.size(), filename);
  }

  // Preserve the reference target's byte-for-byte file mapping for the
  // recorded input, but reach it through readHeader rather than read.
  ReadHeaderFromBytes(data, size, filename);
  return 0;
}