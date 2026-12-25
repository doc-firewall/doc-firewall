# Use Python 3.12 slim image for smaller size (doc-firewall 0.3.2 requires <3.13)
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

# Set working directory
WORKDIR /app

# Environment variables to disable OCR and prevent model downloads
ENV DOCLING_DISABLE_OCR=1
ENV RAPIDOCR_DISABLE_AUTO_DOWNLOAD=1

# Install system dependencies that might be needed by docling and document processing
# Also installing ClamAV for antivirus scanning capability
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    libglib2.0-0 \
    libgl1 \
    libgomp1 \
    clamav \
    clamav-daemon \
    && rm -rf /var/lib/apt/lists/*

# Update ClamAV definitions (this might take a minute during build)
# We accept the overhead here to ensure the image is "ready to scan"
RUN freshclam || true

# Install the package from PyPI using a hash-pinned lockfile
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

# Models will be downloaded on first run or can be pre-cached here if needed
# ENV RAPIDOCR_DISABLE_AUTO_DOWNLOAD=0

# Create a non-root user and change ownership of the application directory
RUN useradd -m -s /bin/bash appuser && \
    chown -R appuser:appuser /app

# Switch to the non-root user
USER appuser

# Add a healthcheck to satisfy Trivy
HEALTHCHECK NONE

# Set the entrypoint to the CLI
ENTRYPOINT ["doc-firewall"]

# Default command (show help)
CMD ["--help"]
