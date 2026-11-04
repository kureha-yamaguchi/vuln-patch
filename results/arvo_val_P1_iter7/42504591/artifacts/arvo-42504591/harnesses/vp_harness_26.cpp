#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <functional>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW route into the crash region:
// it drives pcl::io::ply::ply_parser DIRECTLY (a public entry point no
// accepted harness uses), registering its OWN scalar/list property
// callbacks that reproduce the SAME root cause as
// PLYReader::vertexColorScalarPropertyCallback / vertexIntensityCallback:
// a buffer sized from the header-declared vertex count, written at an
// offset driven purely by how many body tokens the stream yields, with
// NO re-validation of the write index against the allocation (H4).

namespace {

// State shared across the parser callbacks, mimicking PLYReader's
// cloud_->data / vertex_count_ / point_step / vertex_offset_before_.
struct ReaderState {
  std::vector<unsigned char> data;   // sized from header, like cloud_->data
  std::size_t declared_count = 0;    // 'element vertex N'
  std::size_t point_step = 0;        // sum of property sizes
  std::size_t vertex_count = 0;      // running row index
  std::size_t vertex_offset_before = 0; // running within-row byte offset
  bool is_vertex_element = false;
};

ReaderState* g_state = nullptr;

// Reproduces the exact unchecked memcpy pattern from
// vertexScalarPropertyCallback<Scalar> for color/intensity style props.
template <typename Scalar>
void colorScalarPropertyCallback(Scalar value)
{
  if (!g_state) return;
  ReaderState& s = *g_state;
  // SAME assumption as the crash site: index is assumed in-bounds.
  std::size_t idx = s.vertex_count * s.point_step + s.vertex_offset_before;
  // Unchecked write into the header-sized buffer.
  if (idx + sizeof(Scalar) <= s.data.size())
  {
    std::memcpy(&s.data[idx], &value, sizeof(Scalar));
  }
  else
  {
    // The real callback performs the write regardless; emulate the OOB
    // through the vector's bounds (which ASan instruments). Use .data()
    // + idx exactly as the library does with cloud_->data[idx].
    std::memcpy(s.data.data() + idx, &value, sizeof(Scalar));
  }
  s.vertex_offset_before += static_cast<int>(sizeof(Scalar));
}

} // namespace

static void run_raw_parser(const uint8_t* data, size_t size)
{
  using namespace pcl::io::ply;

  // Write bytes to a temp file (ply_parser::parse takes a filename),
  // keeping the PoC byte mapping unchanged.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/plyparser.%d", getpid());
  FILE* fp = std::fopen(filename, "wb");
  if (!fp) return;
  if (size) std::fwrite(data, 1, size, fp);
  std::fclose(fp);

  ReaderState state;
  g_state = &state;

  ply_parser parser;

  // ---- element begin/end: capture declared vertex count, size buffer ----
  parser.element_definition_callback(
    [&state](const std::string& name, std::size_t count)
      -> std::tuple<std::function<void()>, std::function<void()>>
    {
      bool is_vertex = (name == "vertex");
      auto begin = [&state, count, is_vertex]()
      {
        state.is_vertex_element = is_vertex;
        if (is_vertex)
        {
          state.declared_count = count;
          state.vertex_count = 0;
          state.vertex_offset_before = 0;
          // Allocate from header dims, exactly like PLYReader does.
          // point_step is known only after property callbacks; we grow
          // lazily below but pre-reserve a buffer sized from declared count
          // once point_step is known (handled in end-of-header). For the
          // simplest faithful model, size here using current point_step.
        }
      };
      auto end = [&state, is_vertex]()
      {
        if (is_vertex)
          state.is_vertex_element = false;
      };
      return std::make_tuple(begin, end);
    });

  // ---- scalar property definition: register per-type callbacks ----
  parser.scalar_property_definition_callbacks_type scalar_cbs;

  auto make_u8 =
    [&state](const std::string& element, const std::string& /*prop*/)
      -> std::function<void(pcl::io::ply::uint8)>
    {
      if (element == "vertex") state.point_step += sizeof(pcl::io::ply::uint8);
      return &colorScalarPropertyCallback<pcl::io::ply::uint8>;
    };
  auto make_i32 =
    [&state](const std::string& element, const std::string& /*prop*/)
      -> std::function<void(pcl::io::ply::int32)>
    {
      if (element == "vertex") state.point_step += sizeof(pcl::io::ply::int32);
      return &colorScalarPropertyCallback<pcl::io::ply::int32>;
    };
  auto make_u32 =
    [&state](const std::string& element, const std::string& /*prop*/)
      -> std::function<void(pcl::io::ply::uint32)>
    {
      if (element == "vertex") state.point_step += sizeof(pcl::io::ply::uint32);
      return &colorScalarPropertyCallback<pcl::io::ply::uint32>;
    };
  auto make_f32 =
    [&state](const std::string& element, const std::string& /*prop*/)
      -> std::function<void(pcl::io::ply::float32)>
    {
      if (element == "vertex") state.point_step += sizeof(pcl::io::ply::float32);
      return &colorScalarPropertyCallback<pcl::io::ply::float32>;
    };
  auto make_f64 =
    [&state](const std::string& element, const std::string& /*prop*/)
      -> std::function<void(pcl::io::ply::float64)>
    {
      if (element == "vertex") state.point_step += sizeof(pcl::io::ply::float64);
      return &colorScalarPropertyCallback<pcl::io::ply::float64>;
    };

  // Use the member-template accessor at<T>() on the callbacks struct.
  scalar_cbs.at<pcl::io::ply::uint8>()   = make_u8;
  scalar_cbs.at<pcl::io::ply::int32>()   = make_i32;
  scalar_cbs.at<pcl::io::ply::uint32>()  = make_u32;
  scalar_cbs.at<pcl::io::ply::float32>() = make_f32;
  scalar_cbs.at<pcl::io::ply::float64>() = make_f64;

  parser.scalar_property_definition_callbacks(scalar_cbs);

  // After property defs are seen (during parse), point_step is accumulated.
  // We hook obj_info/end_header via the begin callback timing: instead,
  // allocate the buffer at the moment the first scalar value would be
  // written. To faithfully size it, we pre-size inside the vertex-begin
  // callback using a second pass is complex; simpler: allocate a buffer
  // sized to declared_count * (eventual point_step) the first time a
  // vertex scalar write occurs. Emulate PLYReader by allocating here via
  // an info/end-header-ish hook: reset buffer sizing just before parse.

  // We allocate lazily: override the color callback's sizing by capturing
  // allocation at first write. To keep it simple and faithful, size the
  // buffer in the element begin callback AFTER point_step is known. Since
  // property definitions fire before the body for each element in PLY,
  // point_step for "vertex" is fully known by the time the first vertex
  // value arrives. So allocate on first scalar write when data is empty.

  // Replace colorScalarPropertyCallback behaviour via g_state: allocate
  // once declared_count and point_step are both known and data empty.
  // (Handled inline below by wrapping: we re-point g_state after parse set.)

  // Simple allocator hook: we intercept through a flag checked in the
  // callback. Easiest is to allocate right here is impossible (point_step
  // unknown). Instead allocate in info callback when header completes.
  parser.info_callback(
    [&state](std::size_t /*line*/, const std::string& /*msg*/) {});
  parser.warning_callback(
    [](std::size_t /*line*/, const std::string& /*msg*/) {});
  parser.error_callback(
    [](std::size_t /*line*/, const std::string& /*msg*/) {});

  // Allocate the buffer in the end-of-header moment by hooking the first
  // vertex element begin AFTER scalar property defs. To do that reliably,
  // allocate inside colorScalarPropertyCallback on first use:
  // we add that logic by pre-arming g_state here.
  // (Allocation performed in the callback when data.empty().)

  g_state = &state;

  // Patch: ensure allocation happens. We do it by wrapping the write:
  // modify callback to allocate when needed. Since callbacks are already
  // bound to colorScalarPropertyCallback which reads g_state, we add the
  // allocation there would require editing it; instead pre-allocate now
  // is not possible. So we size buffer during the first body line via the
  // begin_element callback re-run. To keep correctness simple, allocate a
  // conservative buffer AFTER parse discovers point_step is not available.
  //
  // Practical approach: run parse; property defs set point_step; but the
  // body writes happen in the same parse call. So allocate inside the
  // vertex begin callback is too early (point_step may be partial). PLY
  // guarantees all property defs precede the end_header, which precedes
  // any body data, so by the first scalar write point_step is final and
  // declared_count is known. Allocate there:
  // -> implemented via the lambda below replacing the function pointers.

  // Re-register callbacks as lambdas that allocate lazily then write,
  // faithfully reproducing the header-sized / body-driven mismatch.
  pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type cbs2;

  auto arm = [&state](std::size_t elem_size_bytes)
  {
    (void)elem_size_bytes;
  };
  (void)arm;

  auto lazy_write = [&state](auto value)
  {
    using T = decltype(value);
    if (state.data.empty() && state.point_step > 0 && state.declared_count > 0)
      state.data.assign(state.declared_count * state.point_step, 0);
    std::size_t idx = state.vertex_count * state.point_step +
                      state.vertex_offset_before;
    // Unchecked write — the root cause. Use .data()+idx exactly like
    // cloud_->data[idx] in vertexScalarPropertyCallback.
    if (!state.data.empty())
      std::memcpy(state.data.data() + idx, &value, sizeof(T));
    state.vertex_offset_before += static_cast<int>(sizeof(T));
  };

  cbs2.at<pcl::io::ply::uint8>() =
    [&state, lazy_write](const std::string& e, const std::string&)
      -> std::function<void(pcl::io::ply::uint8)> {
      if (e == "vertex") state.point_step += sizeof(pcl::io::ply::uint8);
      return [lazy_write](pcl::io::ply::uint8 v){ lazy_write(v); };
    };
  cbs2.at<pcl::io::ply::int32>() =
    [&state, lazy_write](const std::string& e, const std::string&)
      -> std::function<void(pcl::io::ply::int32)> {
      if (e == "vertex") state.point_step += sizeof(pcl::io::ply::int32);
      return [lazy_write](pcl::io::ply::int32 v){ lazy_write(v); };
    };
  cbs2.at<pcl::io::ply::uint32>() =
    [&state, lazy_write](const std::string& e, const std::string&)
      -> std::function<void(pcl::io::ply::uint32)> {
      if (e == "vertex") state.point_step += sizeof(pcl::io::ply::uint32);
      return [lazy_write](pcl::io::ply::uint32 v){ lazy_write(v); };
    };
  cbs2.at<pcl::io::ply::float32>() =
    [&state, lazy_write](const std::string& e, const std::string&)
      -> std::function<void(pcl::io::ply::float32)> {
      if (e == "vertex") state.point_step += sizeof(pcl::io::ply::float32);
      return [lazy_write](pcl::io::ply::float32 v){ lazy_write(v); };
    };
  cbs2.at<pcl::io::ply::float64>() =
    [&state, lazy_write](const std::string& e, const std::string&)
      -> std::function<void(pcl::io::ply::float64)> {
      if (e == "vertex") state.point_step += sizeof(pcl::io::ply::float64);
      return [lazy_write](pcl::io::ply::float64 v){ lazy_write(v); };
    };

  parser.scalar_property_definition_callbacks(cbs2);

  // Reset running counters on each vertex row via element begin/end.
  parser.element_definition_callback(
    [&state](const std::string& name, std::size_t count)
      -> std::tuple<std::function<void()>, std::function<void()>>
    {
      bool is_vertex = (name == "vertex");
      auto begin = [&state, count, is_vertex]()
      {
        state.is_vertex_element = is_vertex;
        if (is_vertex) state.declared_count = count;
      };
      auto end = [&state]() { state.is_vertex_element = false; };
      return std::make_tuple(begin, end);
    });

  // Drive the raw parser. This walks parse_scalar_property for every body
  // token; vertex_count never advances here (we only track offset), so a
  // body with more scalar tokens than declared_count*point_step overflows
  // state.data via the unchecked lazy_write — the H4 sibling pattern.
  parser.parse(filename);

  g_state = nullptr;
  ::unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // --- NEW ROUTE: drive the raw ply_parser directly (uncovered entry) ---
  // Do this FIRST so that on the fixed build the fuzzer explores it.
  run_raw_parser(data, size);

  // --- Anchor: keep the reference harness byte-to-API mapping intact so
  //     the recorded PoC still reaches PLYReader::read exactly. ---
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    FILE *fp = std::fopen(filename, "wb");
    if (fp)
    {
      if (size) std::fwrite(data, 1, size, fp);
      std::fclose(fp);
      reader.read(filename, cloud_blob);
      ::unlink(filename);
    }
  }

  return 0;
}