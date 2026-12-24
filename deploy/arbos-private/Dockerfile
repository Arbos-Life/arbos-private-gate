# A private box's gate and nothing else of Arbos, from the public source (export.ts). The agent beside it is an ordinary
# Arbos box (deploy/arbos-box) from a private registry. release.ts holds the compose that runs the two.
#
#   docker buildx build --platform linux/amd64 -f deploy/arbos-private/Dockerfile .
ARG NODE=node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
FROM ${NODE} AS build
RUN apt-get update && apt-get install -y --no-install-recommends bzip2 && npm install -g pnpm@10.33.0 --no-audit --no-fund
WORKDIR /src
# TDX machines are amd64 only.
ADD --checksum=sha256:0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7 https://github.com/restic/restic/releases/download/v0.20.0/restic_0.20.0_linux_amd64.bz2 /restic.bz2
RUN bunzip2 /restic.bz2 && chmod 0755 /restic
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY server ./server
COPY deploy ./deploy
RUN node deploy/arbos-private/bundle.mjs

FROM ${NODE}
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl && rm -rf /var/lib/apt/lists/* \
  # The two containers share /work, and the volume takes its owner from the first of them. Both images know the agent as 1000.
  && install -d -o 1000 -g 1000 /work
COPY --from=build /restic /usr/local/bin/restic
COPY --from=build /src/package.json /src/dist-server/private-box/main.js /src/dist-server/private-box/snapshot.js /app/
RUN restic version && openssl version
WORKDIR /app
CMD ["node", "main.js"]
