# Run phase module `variant`: the vuln-patch pipeline inside the target's own
# OSS-Fuzz builder image, so generated harnesses are compiled by the project's
# real build (`compile` -> build.sh) with its real include paths and libraries.
#
# The base-builder ships Python 3.11 (built from source) and pip, which is
# what the pipeline needs; the extra wheels below are the same set the
# repo's Modal driver installs into ARVO images (fuzz-introspector's C/C++
# frontends for the code index, --no-deps because its own requirement list
# does not build here; the heuristic fallback is used if the import fails).
ARG target_base_image
ARG crs_version
FROM ${target_base_image}

COPY --from=libcrs . /opt/libCRS
RUN /opt/libCRS/install.sh --cli

RUN python3 -m pip install --no-cache-dir \
        "anthropic>=1.0" "openai>=1.0" httpx \
        tree-sitter==0.23.2 tree-sitter-c==0.23.4 tree-sitter-cpp==0.23.4 \
        tree-sitter-go==0.23.4 tree-sitter-java==0.23.5 tree-sitter-rust==0.23.2 \
        tree-sitter-python==0.23.6 tree-sitter-languages==1.10.2 PyYAML==6.0.1 \
        networkx cxxfilt==0.3.0 rust-demangler tqdm psutil toml \
    && python3 -m pip install --no-cache-dir --no-deps fuzz-introspector==0.1.10

# The pipeline: only the modules oss_fuzz.run_poc imports.
COPY src/config.py src/llm.py src/variant.py /opt/vuln-patch/src/
COPY src/oss_fuzz/ /opt/vuln-patch/src/oss_fuzz/
COPY oss-crs/docker-compose/entry.sh oss-crs/docker-compose/vp_crs.py /opt/vuln-patch/oss-crs/
RUN chmod +x /opt/vuln-patch/oss-crs/entry.sh \
    && rm -rf /opt/vuln-patch/src/oss_fuzz/tests /opt/vuln-patch/src/oss_fuzz/__pycache__

ENV PYTHONPATH=/opt/vuln-patch/src \
    PYTHONUNBUFFERED=1 \
    VP_COMPILE_CMD=compile

CMD ["/opt/vuln-patch/oss-crs/entry.sh"]
