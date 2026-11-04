#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ascii_io.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <unistd.h>

static bool writeFile(const char *path, const uint8_t *buf, size_t len) {
  FILE *fp = fopen(path, "wb");
  if (!fp)
    return false;
  if (len)
    fwrite(buf, len, 1, fp);
  fclose(fp);
  return true;
}

static std::uint32_t typeSizeOf(std::uint8_t dt) {
  switch (dt) {
    case pcl::PCLPointField::INT8:
    case pcl::PCLPointField::UINT8:   return 1;
    case pcl::PCLPointField::INT16:
    case pcl::PCLPointField::UINT16:  return 2;
    case pcl::PCLPointField::INT32:
    case pcl::PCLPointField::UINT32:
    case pcl::PCLPointField::FLOAT32: return 4;
    case pcl::PCLPointField::FLOAT64: return 8;
    default: return 4;
  }
}

// Route 1 (H7): the parallel ASCII point-cloud reader. The declared field
// layout (count / datatypes) is carved from the fuzz bytes; the number of rows
// and tokens per row come from the body, so the fuzzer owns the relation
// between declared dimensions and values actually written into cloud.data.
static void driveAsciiReader(const uint8_t *data, size_t size, int pid) {
  if (size < 3)
    return;

  const uint8_t ctl0 = data[0];
  const uint8_t ctl1 = data[1];
  const uint8_t ctl2 = data[2];

  // Number of fields: 1..8 from ctl0, datatype per field from ctl1/ctl2 bits.
  const size_t nfields = static_cast<size_t>(ctl0 % 8) + 1;
  std::vector<pcl::PCLPointField> fields;
  fields.reserve(nfields);
  std::uint32_t offset = 0;
  const uint32_t typebits = (static_cast<uint32_t>(ctl1) << 8) | ctl2;
  for (size_t i = 0; i < nfields; ++i) {
    pcl::PCLPointField f;
    f.name = std::string("f") + std::to_string(i);
    // datatypes 1..8 (INT8..FLOAT64)
    std::uint8_t dt = static_cast<std::uint8_t>(((typebits >> (i * 2)) + i + ctl0) % 8 + 1);
    f.datatype = dt;
    f.count = 1;
    f.offset = offset;
    offset += typeSizeOf(dt);
    fields.push_back(f);
  }

  static const char *kSeps[] = {", ", " ", ",", " ,\t", ";", "\t"};
  const std::string seps = kSeps[(ctl1 >> 4) % (sizeof(kSeps) / sizeof(kSeps[0]))];

  char fname[256];
  snprintf(fname, sizeof(fname), "/tmp/libfuzzer_ascii.%d.txt", pid);
  // header-less ASCII: the body is the rest of the fuzz input verbatim
  if (!writeFile(fname, data + 3, size - 3))
    return;

  {
    pcl::ASCIIReader areader;
    areader.setInputFields(fields);
    areader.setSepChars(seps);

    pcl::PCLPointCloud2 acloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    areader.read(fname, acloud, origin, orientation, file_version, 0);
  }
  unlink(fname);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const int pid = static_cast<int>(getpid());

  // New route first: ASCII reader over the same bytes.
  driveAsciiReader(data, size, pid);

  // Anchor: same bytes-to-file mapping as the reference harness, but drive the
  // PLY parser via the explicit readHeader entry point (which parses the whole
  // body into cloud_->data through the scalar property callbacks).
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", pid);
  if (!writeFile(filename, data, size))
    return 0;

  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(filename, cloud_blob, origin, orientation,
                      ply_version, data_type, data_idx, 0);
  }

  unlink(filename);
  return 0;
}