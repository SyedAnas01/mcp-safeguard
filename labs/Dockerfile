# One image per challenge:  docker build --build-arg CHALLENGE=01-toolbox-redirect-ssrf -t mcp-lab/01-toolbox-redirect-ssrf .
# Build context is labs/. WITH_SCANNER=1 also installs mcp-safeguard (used by verify.sh --docker).
FROM python:3.12-slim
ARG CHALLENGE
ARG WITH_SCANNER=0
RUN pip install --no-cache-dir "fastmcp>=4.2" "httpx>=0.25" \
 && if [ "$WITH_SCANNER" = "1" ]; then pip install --no-cache-dir mcp-safeguard; fi
COPY common /app/common
COPY ${CHALLENGE} /app/${CHALLENGE}
RUN useradd -m lab && chown -R lab /app
USER lab
WORKDIR /app/${CHALLENGE}
ENV PYTHONUNBUFFERED=1
CMD ["python", "server.py"]
