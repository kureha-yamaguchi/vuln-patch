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

// H6: duplicate / re-declared 'element vertex' in the header.
//
// Root cause under test: PLYReader sizes cloud_->data in endHeaderCallback
// from one 'element vertex N' value, but the per-vertex writes index with
// vertex_count_ * point_step + offset using whatever count/layout the body
// actually drives. Two 'element vertex' lines with different counts make the
// resize use one value and the writes advance past it.
//
// Anchor: we still feed the fuzz bytes to PLYReader::read exactly as the
// reference harness does (raw bytes written to a temp file, no re-encoding),
// so the recorded PoC remains a valid seed. We splice a duplicated-element
// header in FRONT of a fuzzer-owned body so mutation starts inside the H6
// dialect. We also carve both vertex counts from the fuzz bytes and give the
// fuzzer the full range.
//
// New route / new evidence:
//   * drives the PolygonMesh overload of PLYReader::read (a public entry
//     point the accepted harnesses do not call), then
//   * a metamorphic oracle no sanitizer performs: after a successful parse of
//     a single-element cloud, width*height must equal the number of points
//     implied by data.size()/point_step. A fix that merely suppresses the
//     overflow but leaves the sizing inconsistent is caught here.

static void write_temp(const char *fn, const std::string &s) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return;
  fwrite(s.data(), 1, s.size(), fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve two independent vertex counts from the leading bytes, full range.
  uint32_t count1 = 1, count2 = 9;
  size_t off = 0;
  if (size >= 4) {
    count1 = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
             ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    off = 4;
  }
  if (size >= 8) {
    count2 = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
             ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    off = 8;
  }

  const uint8_t *body = data + (off <= size ? off : size);
  size_t body_len = size - (off <= size ? off : size);

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_h6.%d", (int)getpid());

  // ---- Route A: the recorded-PoC anchor path, verbatim byte mapping. ----
  // Feed the raw fuzz bytes to PLYReader::read exactly like the reference
  // harness, so the seeded PoC still reaches the anchored crash site.
  {
    FILE *fp = fopen(filename, "wb");
    if (fp) {
      fwrite(data, 1, size, fp);
      fclose(fp);
      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read(filename, cloud_blob);
      unlink(filename);
    }
  }

  // ---- Route B: H6 variant -- duplicated 'element vertex' header. ----
  // Build the container in-harness so the fuzzer starts inside the dialect.
  {
    char c1[16], c2[16];
    snprintf(c1, sizeof(c1), "%u", (unsigned)count1);
    snprintf(c2, sizeof(c2), "%u", (unsigned)count2);

    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += c1;
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "element vertex ";
    ply += c2;
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "end_header\n";
    // Fuzzer-owned body bytes spliced after the header.
    ply.append(reinterpret_cast<const char *>(body), body_len);

    write_temp(filename, ply);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    int ret = reader.read(filename, cloud_blob);
    unlink(filename);

    // Metamorphic / consistency oracle (no sanitizer checks this):
    // On a successful parse the declared cloud dimensions must agree with the
    // amount of data actually allocated. If point_step is sane and width*height
    // implies more points than the buffer can hold, the sizing is internally
    // inconsistent -- the exact precondition the overflow exploits.
    if (ret == 0 && cloud_blob.point_step > 0) {
      std::size_t npoints =
          static_cast<std::size_t>(cloud_blob.width) *
          static_cast<std::size_t>(cloud_blob.height);
      std::size_t need = npoints * static_cast<std::size_t>(cloud_blob.point_step);
      if (need > cloud_blob.data.size()) {
        fprintf(stderr,
                "[oracle:ply-size] width*height*point_step=%zu exceeds "
                "data.size()=%zu (point_step=%u width=%u height=%u)\n",
                need, cloud_blob.data.size(),
                (unsigned)cloud_blob.point_step,
                (unsigned)cloud_blob.width, (unsigned)cloud_blob.height);
        std::abort();
      }
    }
  }

  // ---- Route C: PolygonMesh public entry point (not used by other harnesses). ----
  {
    char c1[16], c2[16];
    snprintf(c1, sizeof(c1), "%u", (unsigned)count1);
    snprintf(c2, sizeof(c2), "%u", (unsigned)count2);

    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += c1;
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "element vertex ";
    ply += c2;
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "element face 0\n";
    ply += "property list uchar int vertex_indices\n";
    ply += "end_header\n";
    ply.append(reinterpret_cast<const char *>(body), body_len);

    write_temp(filename, ply);

    pcl::PolygonMesh mesh;
    pcl::PLYReader reader;
    reader.read(filename, mesh);
    unlink(filename);
  }

  return 0;
}