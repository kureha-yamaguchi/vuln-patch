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
  if (size == 0 || size > 131072)
    return 0;

  auto byte_at = [&](size_t index) -> uint8_t { return data[index % size]; };

  static const char *const types[] = {
      "uchar", "char", "short", "ushort", "int", "uint", "float", "double"};
  static const char *const names[] = {
      "red",          "green",       "blue",      "alpha",
      "diffuse_red",  "diffuse_green", "diffuse_blue", "rgb",
      "rgba",         "x",           "y",         "z",
      "normal_x",     "normal_y",    "intensity", "confidence"};
  static const char *const colors[] = {"alpha", "green", "blue", "red"};
  static const char hex[] = "0123456789abcdef";

  const size_t extra_count = byte_at(0) & 7u;
  const unsigned rotation = byte_at(1) & 3u;
  const uint8_t placement = byte_at(2);
  const unsigned vertex_count = 1u + (byte_at(18) & 3u);

  std::string ascii = "ply\nformat ascii 1.0\nelement vertex ";
  ascii += std::to_string(vertex_count);
  ascii += "\nproperty float x\n";

  auto append_extra = [&](size_t i) {
    const uint8_t name_byte = byte_at(3 + 2 * i);
    ascii += "property ";
    ascii += types[byte_at(4 + 2 * i) & 7u];
    ascii += ' ';
    if (name_byte & 0x80u) {
      ascii += "p_";
      ascii += hex[name_byte >> 4];
      ascii += hex[name_byte & 15u];
    } else {
      ascii += names[name_byte & 15u];
    }
    ascii += '\n';
  };

  for (size_t i = 0; i < extra_count; ++i)
    if (placement & (1u << i))
      append_extra(i);

  // Each declaration is uchar, but the fuzz input controls their order.
  // In particular, an amendment-dependent color can precede its base field.
  for (unsigned i = 0; i < 4; ++i) {
    ascii += "property uchar ";
    ascii += colors[(rotation + i) & 3u];
    ascii += '\n';
  }

  for (size_t i = 0; i < extra_count; ++i)
    if (!(placement & (1u << i)))
      append_extra(i);

  ascii += "end_header\n";
  for (unsigned row = 0; row < vertex_count; ++row) {
    ascii += '0';
    for (size_t field = 0; field < 4 + extra_count; ++field)
      ascii += " 0";
    ascii += '\n';
  }

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d",
                static_cast<int>(getpid()));

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  const bool wrote_ascii =
      std::fwrite(ascii.data(), 1, ascii.size(), fp) == ascii.size();
  std::fclose(fp);
  if (!wrote_ascii) {
    unlink(filename);
    return 0;
  }

  // Take the ASCII property-definition route before replaying the raw seed.
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int version = 0;
    int data_type = 0;
    unsigned int data_index = 0;
    reader.readHeader(filename, cloud, origin, orientation, version, data_type,
                      data_index, 0);
  }

  // Preserve the reference harness's unchanged bytes-to-file mapping.
  fp = std::fopen(filename, "wb");
  if (!fp) {
    unlink(filename);
    return 0;
  }
  const bool wrote_raw = std::fwrite(data, 1, size, fp) == size;
  std::fclose(fp);
  if (wrote_raw) {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int version = 0;
    int data_type = 0;
    unsigned int data_index = 0;
    reader.readHeader(filename, cloud, origin, orientation, version, data_type,
                      data_index, 0);
  }

  unlink(filename);
  return 0;
}