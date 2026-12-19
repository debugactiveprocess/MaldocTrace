FROM cccs/assemblyline-v4-service-base:stable

ENV SERVICE_PATH maldoctrace_al.MaldocTrace

# The wheel carries the static maldoctrace binary.
USER root
RUN pip install --no-cache-dir maldoctrace
USER assemblyline

WORKDIR /opt/al_service
COPY . .
