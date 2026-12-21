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

bool write_file(const char* filename, const void* bytes, size_t size) {
  FILE* fp = fopen(filename, "wb");
  if (!fp)
    return false;
  const bool written = fwrite(bytes, size, 1, fp) == 1;
  const bool closed = fclose(fp) == 0;
  return written && closed;
}

std::string property_name(const uint8_t* data, size_t size, size_t index) {
  static const char* names[] = {
      "alpha", "green", "blue", "red",
      "diffuse_alpha", "diffuse_green", "diffuse_blue", "diffuse_red"};

  if ((data[4] & 1) == 0)
    return names[data[(2 * index) % size] & 7];

  // Permit mutations to test names outside the usual color vocabulary,
  // while keeping each generated declaration a valid single PLY token.
  std::string name;
  const size_t start = 8 + 8 * index;
  for (size_t j = start; j < size && j < start + 8; ++j) {
    const unsigned char c = data[j];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_')
      name += static_cast<char>(c);
    else
      name += '_';
  }
  return name.empty() ? names[data[(2 * index) % size] & 7] : name;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 5 || size > (1u << 20))
    return 0;

  static const char* types[] = {
      "char", "ushort", "float", "int",
      "uchar", "short", "uint", "double"};

  const size_t property_count = 1 + (data[2] & 7);
  const size_t vertex_count = 1 + (data[3] & 1);

  std::string ascii = "ply\nformat ascii 1.0\n";
  ascii += "element vertex " + std::to_string(vertex_count) + "\n";
  ascii += "property float x\nproperty float y\nproperty float z\n";
  for (size_t i = 0; i < property_count; ++i) {
    ascii += "property ";
    ascii += types[data[(2 * i + 1) % size] & 7];
    ascii += ' ';
    ascii += property_name(data, size, i);
    ascii += '\n';
  }
  ascii += "end_header\n";
  for (size_t row = 0; row < vertex_count; ++row) {
    ascii += "0 0 0";
    for (size_t i = 0; i < property_count; ++i)
      ascii += " 0";
    ascii += '\n';
  }

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

  // Exercise full-read mode on an ASCII PLY whose property names, types,
  // and ordering are controlled by the input. The recorded seed selects
  // uchar alpha before any red property.
  if (write_file(filename, ascii.data(), ascii.size())) {
    pcl::PCLPointCloud2 ascii_cloud;
    pcl::PLYReader ascii_reader;
    ascii_reader.read(filename, ascii_cloud);
  }
  unlink(filename);

  // Preserve the reference harness's byte-for-byte input mapping so the
  // recorded PoC remains an anchor after the ASCII route.
  if (write_file(filename, data, size)) {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }
  unlink(filename);
  return 0;
}