from setuptools import find_packages, setup
from setuptools.command.build_py import build_py


# Existing host providers used by the normal service, not qualification runners.
HOST_PROVIDERS = {
    'libvirt_bus_connection', 'libvirt_bus_inventory_host', 'libvirt_bus_prerequisites',
    'libvirt_loop_sdk', 'libvirt_postboot_journal', 'libvirt_postboot_readonly_journal',
    'libvirt_service_generation', 'libvirt_service_process', 'libvirt_service_units',
    'libvirt_systemd_bus', 'libvirt_vm_session', 'openwrt_vm_probe',
    'vm_application_entry', 'vm_application_prerequisites', 'vm_application_runtime',
    'vm_application_service', 'vm_application_session', 'vm_host_inventory',
    'vm_overlay_worker_main', 'vm_template_catalog',
}


class RuntimeBuild(build_py):
    def find_package_modules(self, package, package_dir):
        modules=super().find_package_modules(package,package_dir)
        return [module for module in modules if package!='tools' or module[1] in HOST_PROVIDERS]

setup(
    name="dnlab-runtime",
    version="0.1.0",
    packages=[*find_packages(include=['dnlab_runtime','dnlab_runtime.*']),'tools'],
    cmdclass={'build_py':RuntimeBuild},
    python_requires=">=3.11",
    entry_points={"console_scripts": ["dnlab-runtime=dnlab_runtime.cli:main"]},
)
