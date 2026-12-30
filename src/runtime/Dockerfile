# syntax=docker/dockerfile:1.7
ARG RUNTIME_BASE=python:3.13-slim
FROM ${RUNTIME_BASE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/dnlab-runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iptables util-linux ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY setup.py pyproject.toml ./
COPY dnlab_runtime ./dnlab_runtime
COPY tools/libvirt_bus_connection.py tools/libvirt_bus_inventory_host.py tools/libvirt_bus_prerequisites.py \
     tools/libvirt_loop_sdk.py tools/libvirt_postboot_journal.py tools/libvirt_postboot_readonly_journal.py \
     tools/libvirt_service_generation.py tools/libvirt_service_process.py tools/libvirt_service_units.py \
     tools/libvirt_systemd_bus.py tools/libvirt_vm_session.py tools/openwrt_vm_probe.py \
     tools/vm_application_entry.py tools/vm_application_prerequisites.py tools/vm_application_runtime.py \
     tools/vm_application_service.py tools/vm_application_session.py tools/vm_host_inventory.py \
     tools/vm_overlay_worker_main.py tools/vm_template_catalog.py ./tools/
RUN pip install --no-cache-dir .
ENTRYPOINT ["dnlab-runtime"]
CMD ["serve"]
