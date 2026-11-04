# Target build phase: the standard OSS-Fuzz build of the target (ASan,
# libFuzzer), published as the `build` output. The source tree is not
# published: the run module is built FROM the same target image and so
# already carries $SRC exactly as compiled here.
ARG target_base_image
ARG crs_version
FROM ${target_base_image}

COPY --from=libcrs . /opt/libCRS
RUN /opt/libCRS/install.sh --cli

COPY oss-crs/bin/compile_target /usr/local/bin/compile_target
RUN chmod +x /usr/local/bin/compile_target

CMD ["compile_target"]
