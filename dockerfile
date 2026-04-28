# Dockerfile for CyberTrap Dashboard
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements file
COPY requirements-docker.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements-docker.txt

# Copy only the dashboard and shared files
COPY dashboard/ ./dashboard/
COPY utils/ ./utils/
COPY config/ ./config/
COPY models/ ./models/
COPY data/ ./data/

# Create necessary directories
RUN mkdir -p /app/logs /app/data

# Expose port
EXPOSE 5000

# Set environment variables
ENV FLASK_APP=dashboard/app.py
ENV PYTHONUNBUFFERED=1

# Run the dashboard
CMD ["python", "-m", "flask", "run", "--host=0.0.0.0", "--port=5000"]