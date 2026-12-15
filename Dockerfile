FROM ubuntu:26.04 AS runtime-deps
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libqt6network6 libqt6sql6-sqlite libdrogon1t64 libsodium23 util-linux \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /data /app/empty

FROM ubuntu:26.04 AS build-deps
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    g++ cmake ninja-build pkg-config qt6-base-dev libgl-dev libsodium-dev \
    libdrogon-dev libjsoncpp-dev && rm -rf /var/lib/apt/lists/*

FROM build-deps AS build
WORKDIR /source
COPY CMakeLists.txt ./
COPY src/ src/
COPY resources/ resources/
RUN cmake -S . -B /out -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    -DAEGIS_SERVER=OFF -DAEGIS_CLOUD=ON && cmake --build /out --target AegisAuthCloud -j2

FROM runtime-deps
WORKDIR /app
COPY --from=build /out/AegisAuthCloud /app/
COPY scripts/start-cloud.sh /app/
EXPOSE 8080
ENTRYPOINT ["/app/start-cloud.sh"]
