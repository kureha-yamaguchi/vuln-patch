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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  char filename[256];
  std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

  const unsigned int vertex_count = data[6];
  const size_t payload_size = size - 8;
  auto payload_byte = [&](size_t index) -> char {
    return payload_size ? static_cast<char>(data[8 + index % payload_size])
                        : '\0';
  };

  auto write_file = [&](const std::string &contents) -> bool {
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
      return false;
    const bool written =
        std::fwrite(contents.data(), 1, contents.size(), fp) == contents.size();
    std::fclose(fp);
    return written;
  };

  // Exercise the big-endian header entry point with the prerequisite color
  // fields present, before trying a fuzz-controlled declaration order.
  std::string established =
      "ply\nformat binary_big_endian 1.0\nelement vertex " +
      std::to_string(vertex_count) +
      "\nproperty float x\n"
      "property uchar red\nproperty uchar green\n"
      "property uchar blue\nproperty uchar alpha\nend_header\n";
  for (unsigned int vertex = 0; vertex < vertex_count; ++vertex) {
    established.append(4, '\0');
    for (unsigned int channel = 0; channel < 4; ++channel)
      established.push_back(payload_byte(4 * vertex + channel));
  }

  if (!write_file(established)) {
    unlink(filename);
    return 0;
  }
  {
    pcl::PCLPointCloud2 header_cloud;
    pcl::PLYReader header_reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int version = 0;
    int data_type = 0;
    unsigned int data_index = 0;
    header_reader.readHeader(filename, header_cloud, origin, orientation,
                             version, data_type, data_index, 0);
  }

  static const char *const names[] = {
      "alpha", "red", "green", "blue", "diffuse_alpha", "diffuse_red",
      "diffuse_green", "diffuse_blue", "rgba", "rgb", "x", "intensity"};
  static const char *const types[] = {
      "char", "short", "uchar", "ushort",
      "int", "uint", "float", "double"};
  static const unsigned int widths[] = {1, 2, 1, 2, 4, 4, 4, 8};

  // The recorded seed selects uchar alpha as the first variable property.
  // Mutations can select any listed name, type, and ordering; the element
  // count uses the entire byte range.
  const unsigned int property_count = 1 + data[5] % 8;
  unsigned int property_widths[8] = {};
  std::string variant =
      "ply\nformat binary_big_endian 1.0\nelement vertex " +
      std::to_string(vertex_count) + "\nproperty float x\n";
  for (unsigned int i = 0; i < property_count; ++i) {
    const unsigned int name = data[(1 + i) % size] % 12;
    const unsigned int type = data[(3 + i) % size] % 8;
    property_widths[i] = widths[type];
    variant += "property ";
    variant += types[type];
    variant += " ";
    variant += names[name];
    variant += "\n";
  }
  variant += "end_header\n";

  size_t payload_index = 0;
  for (unsigned int vertex = 0; vertex < vertex_count; ++vertex) {
    variant.append(4, '\0');  // A finite, big-endian float x.
    for (unsigned int property = 0; property < property_count; ++property)
      for (unsigned int byte = 0; byte < property_widths[property]; ++byte)
        variant.push_back(payload_byte(payload_index++));
  }

  if (!write_file(variant)) {
    unlink(filename);
    return 0;
  }
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  // Retain the reference target's exact bytes-to-file mapping for the PoC.
  FILE *fp = std::fopen(filename, "wb");
  if (!fp) {
    unlink(filename);
    return 0;
  }
  std::fwrite(data, size, 1, fp);
  std::fclose(fp);

  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }
  unlink(filename);
  return 0;
}