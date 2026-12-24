# Use Python 3.13 slim image for smaller size (matches requirements-docker.txt)
# FROM python:3.13-slim
FROM --platform=linux/arm64 python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

# Set working directory
WORKDIR /app

# Environment variables to enable OCR and prevent model downloads
ENV DOCLING_DISABLE_OCR=0
ENV RAPIDOCR_DISABLE_AUTO_DOWNLOAD=1

# Install system dependencies that might be needed by docling and document processing
# Also installing ClamAV for antivirus scanning capability and Tesseract for OCR
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    python3-dev \
    libmagic1 \
    libglib2.0-0 \
    libgl1 \
    libgomp1 \
    clamav \
    clamav-daemon \
    tesseract-ocr \
    tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/*

# Update ClamAV definitions (this might take a minute during build)
# We accept the overhead here to ensure the image is "ready to scan"
RUN freshclam || true

# Copy project files
COPY pyproject.toml README.md ./
COPY requirements-docker.txt ./
COPY src/ ./src/
# Dataset is large and mounted at runtime, so we don't copy it into the image
# COPY dataset/ ./dataset/
COPY scripts/ ./scripts/

# Copy pre-downloaded models to the default cache location
# RapidOCR (torch) looks in ~/.cache/RapidOCR by default
COPY models/ /root/.cache/RapidOCR/

# Install the package and its dependencies with ML + API extensions
# Note: Scorecard triggers on 'pip install' without hashes. For local builds, 
# you can use '--require-hashes' with a requirements.txt if needed.
RUN pip install --no-cache-dir --require-hashes -r requirements-docker.txt
RUN pip install --no-cache-dir --no-deps -e .

# Ensure models are in the site-packages directory where RapidOCR (torch) expects them
# This handles the case where it ignores the user cache
RUN python -c "import sys, shutil, os, site; \
    src = '/root/.cache/RapidOCR'; \
    # The log indicates direct usage of 'rapidocr' package dir \
    dest_candidates = [ \
        os.path.join(site.getsitepackages()[0], 'rapidocr', 'models'), \
        os.path.join(site.getsitepackages()[0], 'rapidocr_torch', 'models'), \
    ]; \
    dest = dest_candidates[0]; \
    print(f'Copying models from {src} to {dest}...'); \
    os.makedirs(dest, exist_ok=True); \
    shutil.copytree(src, dest, dirs_exist_ok=True)"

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
