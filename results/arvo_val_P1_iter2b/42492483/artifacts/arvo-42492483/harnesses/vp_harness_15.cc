#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-route harness.
//
// The reference harness reaches the memcpy overflow via
//   Mat_VarReadNextInfo -> Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 -> H5Dread
// This harness keeps the EXACT byte-to-API mapping for the PoC (the whole
// (data,size) buffer written to a temp file, opened with MAT_ACC_RDONLY) so the
// recorded PoC still drives the parser identically, but it opens a DIFFERENT
// public route into the same region:
//
//   Mat_VarReadInfo(name)  -> Mat_VarRead(name)
//   and the subsetted reader Mat_VarReadData(..., start, stride, edge)
//
// Mat_VarRead / Mat_VarReadData / Mat_VarReadInfo are public entry points not
// exercised by the accepted set, yet they funnel into the same
// ReadData -> Mat_VarRead73 -> H5Dread -> memcpy path whose inconsistent
// nbytes/dims bookkeeping is the root cause of the overflow.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  // Walk every variable's info, then drive each through the NAME-based public
  // read entry points (Mat_VarReadInfo / Mat_VarRead) and the subsetted reader
  // (Mat_VarReadData). These funnel into the same Mat_VarRead73 -> H5Dread
  // region but via routes the accepted set does not take.
  matvar_t* info = nullptr;
  while ((info = Mat_VarReadNextInfo(matfd)) != nullptr) {
    const char* name = info->name;

    if (name != nullptr) {
      // Route 1: name-based info read, then full read by name.
      matvar_t* vi = Mat_VarReadInfo(matfd, name);
      if (vi != nullptr) {
        Mat_VarFree(vi);
      }

      // Route 2: subsetted hyperslab read by name. This exercises the
      // start/stride/edge path into ReadData -> Mat_VarRead73 with the same
      // dims/nbytes bookkeeping that underlies the overflow.
      matvar_t* vs = Mat_VarReadInfo(matfd, name);
      if (vs != nullptr && vs->rank > 0 && vs->dims != nullptr) {
        int rank = vs->rank;
        std::vector<int> start(rank, 0);
        std::vector<int> stride(rank, 1);
        std::vector<int> edge(rank, 1);
        for (int i = 0; i < rank; ++i) {
          size_t d = vs->dims[i];
          edge[i] = (d > 0) ? static_cast<int>(d > 1 ? d - 1 : d) : 1;
          if (edge[i] < 1) edge[i] = 1;
        }

        size_t nelems = 1;
        for (int i = 0; i < rank; ++i) {
          nelems *= static_cast<size_t>(edge[i]);
        }
        size_t data_size = Mat_SizeOfClass(vs->class_type);
        if (data_size == 0) data_size = 1;
        size_t nbytes = nelems * data_size;
        // Cap the destination buffer so a bogus (overflowing) dims value in the
        // file forces the library to read more than we allocated along this
        // subsetted path.
        if (nbytes > 0 && nbytes < (64u * 1024u * 1024u)) {
          std::vector<unsigned char> buf(nbytes, 0);
          Mat_VarReadData(matfd, vs, buf.data(), &start[0], &stride[0],
                          &edge[0]);
        }
        Mat_VarFree(vs);
      } else if (vs != nullptr) {
        Mat_VarFree(vs);
      }

      // Route 3: the canonical full read-by-name anchor. This is the call that
      // reproduces the known path on the vulnerable build; on the fixed build
      // everything above still runs and gets explored.
      matvar_t* vr = Mat_VarRead(matfd, name);
      if (vr != nullptr) {
        Mat_VarGetSize(vr);
        Mat_VarFree(vr);
      }
    }

    Mat_VarFree(info);
  }

  Mat_Close(matfd);

  return 0;
}