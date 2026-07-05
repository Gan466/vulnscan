from setuptools import setup, find_packages

setup(
    name="vulnscan",
    version="0.1.0",
    packages=find_packages(),
    package_data={"vulnscan": ["data/*.json"]},
    install_requires=["requests>=2.31.0", "urllib3>=2.0.0"],
    entry_points={"console_scripts": ["vulnscan=vulnscan.cli:main"]},
    python_requires=">=3.9",
)
