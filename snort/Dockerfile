# Snort 2.9 (Ubuntu 22.04 package), as close as possible to the Snort 2.9.20 build of PL7.
FROM ubuntu:22.04@sha256:0e5e4a57c2499249aafc3b40fcd541e9a456aab7296681a3994d631587203f97
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends snort && rm -rf /var/lib/apt/lists/*
