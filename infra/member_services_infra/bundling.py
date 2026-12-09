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
    def __init__(self, source: Path) -> None:
        self.source = source

    def try_bundle(self, output_dir: str, *args, **kwargs) -> bool:
        uv = shutil.which("uv")
        if uv is None:
            return False
        subprocess.run(  # noqa: S603
            [uv, "pip", "install", "--quiet", "--target", output_dir,
             "--python-platform", PLATFORM, "--python-version", PYTHON,
             "--only-binary", ":all:", "-r", str(self.source / "requirements.txt")],
            check=True,
        )
        for file in self.source.glob("*.py"):
            shutil.copy2(file, output_dir)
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
