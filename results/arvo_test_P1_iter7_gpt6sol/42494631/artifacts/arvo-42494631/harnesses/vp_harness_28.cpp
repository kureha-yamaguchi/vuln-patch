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
#include <vector>
#include <unistd.h>

namespace {

struct Property {
  const char* name;
  const char* type;
  unsigned width;
};

bool write_file(const char* path, const uint8_t* bytes, size_t size) {
  FILE* file = std::fopen(path, "wb");
  if (!file)
    return false;
  const bool written = std::fwrite(bytes, 1, size, file) == size;
  const bool closed = std::fclose(file) == 0;
  return written && closed;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 65536)
    return 0;

  static const char* const names[] = {
      "green", "blue", "alpha", "red",
      "diffuse_green", "diffuse_blue", "diffuse_alpha", "diffuse_red",
      "r", "g", "b", "x", "y", "z", "intensity", "rgb"};
  static const Property types[] = {
      {nullptr, "uchar", 1}, {nullptr, "char", 1},
      {nullptr, "ushort", 2}, {nullptr, "short", 2},
      {nullptr, "uint", 4}, {nullptr, "float", 4},
      {nullptr, "int", 4}, {nullptr, "double", 8}};

  const Property dependent{names[data[0] & 15], "uchar", 1};
  const Property coordinates[] = {
      {"x", "float", 4}, {"y", "float", 4}, {"z", "float", 4}};

  std::vector<Property> properties;
  const unsigned dependent_position = data[5] & 3;
  for (unsigned i = 0; i != 4; ++i) {
    if (i == dependent_position)
      properties.push_back(dependent);
    if (i < 3)
      properties.push_back(coordinates[i]);
  }

  const Property& extra_type1 = types[data[2] & 7];
  const Property& extra_type2 = types[data[4] & 7];
  properties.push_back(
      {names[data[1] & 15], extra_type1.type, extra_type1.width});
  properties.push_back(
      {names[data[3] & 15], extra_type2.type, extra_type2.width});

  std::string big_endian =
      "ply\nformat binary_big_endian 1.0\nelement vertex ";
  big_endian += std::to_string(static_cast<unsigned>(data[6]));
  big_endian += '\n';
  for (const Property& property : properties) {
    big_endian += "property ";
    big_endian += property.type;
    big_endian += ' ';
    big_endian += property.name;
    big_endian += '\n';
  }
  big_endian += "end_header\n";

  size_t cursor = 7;
  for (unsigned vertex = 0; vertex < data[6]; ++vertex) {
    for (const Property& property : properties) {
      for (unsigned byte = 0; byte < property.width; ++byte)
        big_endian.push_back(static_cast<char>(data[(cursor++) % size]));
    }
  }

  char variant_path[256];
  char original_path[256];
  std::snprintf(variant_path, sizeof(variant_path),
                "/tmp/libfuzzer.%d.big-endian.ply", static_cast<int>(getpid()));
  std::snprintf(original_path, sizeof(original_path),
                "/tmp/libfuzzer.%d.original.ply", static_cast<int>(getpid()));

  if (!write_file(variant_path,
                  reinterpret_cast<const uint8_t*>(big_endian.data()),
                  big_endian.size())) {
    unlink(variant_path);
    return 0;
  }
  if (!write_file(original_path, data, size)) {
    unlink(variant_path);
    unlink(original_path);
    return 0;
  }

  // Enter through the mesh-loading API first, on the constructed
  // binary-big-endian file, before either direct reader call.
  pcl::PolygonMesh mesh;
  pcl::io::loadPLYFile(variant_path, mesh);

  pcl::PCLPointCloud2 variant_cloud;
  pcl::PLYReader variant_reader;
  variant_reader.read(variant_path, variant_cloud);

  // Preserve the reference harness's unchanged bytes-to-file mapping.
  pcl::PCLPointCloud2 original_cloud;
  pcl::PLYReader original_reader;
  original_reader.read(original_path, original_cloud);

  unlink(variant_path);
  unlink(original_path);
  return 0;
}