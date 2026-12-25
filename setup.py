from pathlib import Path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.dist import Distribution
from setuptools.errors import SetupError

HOST_EXE = Path(__file__).parent / "wincage" / "sandbox_host.exe"


class BinaryDistribution(Distribution):
    def has_ext_modules(self):
        return True


class BinaryWheel(bdist_wheel):
    # The payload is an x64 exe, not an extension module, so the tag follows
    # the exe rather than the interpreter or host doing the build.
    def get_tag(self):
        return "py3", "none", "win_amd64"

    # Editable installs never call run(), so they work before the exe is built.
    def run(self):
        if not HOST_EXE.is_file():
            raise SetupError(
                f"{HOST_EXE} is missing, so the wheel would be unusable. wincage is "
                "Windows only and its sdist has no binaries. From an MSYS2 UCRT64 "
                "shell in the source root, run: bash wincage/build.sh"
            )
        super().run()


setup(distclass=BinaryDistribution, cmdclass={"bdist_wheel": BinaryWheel})
