"""Package the backend Lambdas with their pinned dependencies for arm64.

Local bundling uses uv to fetch Linux aarch64 wheels, so no Docker is needed.
If uv isn't on the PATH, CDK falls back to the Lambda Python build image.
"""

import shutil
import subprocess  # noqa: S404
from pathlib import Path

import jsii
from aws_cdk import BundlingOptions, DockerImage, ILocalBundling
from aws_cdk import aws_lambda as lambda_

PLATFORM = "aarch64-manylinux_2_28"
PYTHON = "3.12"


@jsii.implements(ILocalBundling)
class UvBundling:
    """Install requirements.txt for Linux arm64 with uv, then copy the code.

    ``include`` names files or packages under ``source`` to copy; by default
    every top-level ``*.py`` file.
    """

    def __init__(
        self,
        source: Path,
        *,
        python: str = PYTHON,
        platform: str = PLATFORM,
        include: list[str] | None = None,
    ) -> None:
        self.source = source
        self.python = python
        self.platform = platform
        self.include = include

    def try_bundle(self, output_dir: str, *args, **kwargs) -> bool:
        uv = shutil.which("uv")
        if uv is None:
            return False
        subprocess.run(  # noqa: S603
            [uv, "pip", "install", "--quiet", "--target", output_dir,
             "--python-platform", self.platform, "--python-version", self.python,
             "--only-binary", ":all:", "-r", str(self.source / "requirements.txt")],
            check=True,
        )
        out = Path(output_dir)
        names = self.include or [p.name for p in self.source.glob("*.py")]
        for name in names:
            src = self.source / name
            if src.is_dir():
                shutil.copytree(src, out / name, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy2(src, out / name)
        return True


def python_code(source: Path) -> lambda_.Code:
    return lambda_.Code.from_asset(
        str(source),
        exclude=["__pycache__", "*.pyc"],
        bundling=BundlingOptions(
            image=DockerImage.from_registry("public.ecr.aws/sam/build-python3.12"),
            platform="linux/arm64",
            command=["bash", "-c",
                     "pip install --only-binary :all: -r requirements.txt -t /asset-output"
                     " && cp *.py /asset-output/"],
            local=UvBundling(source),
        ),
    )
