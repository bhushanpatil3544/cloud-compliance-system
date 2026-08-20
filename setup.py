from setuptools import setup, find_packages

setup(
    name="cloudguard",
    version="1.0.0",
    description="CloudGuard – AI-Powered Cloud Security & Compliance Monitoring Platform",
    author="Bhushan Patil",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "pyspark>=3.4.0",
        "fastapi>=0.100.0",
        "uvicorn>=0.22.0",
        "sqlalchemy>=2.0.0",
        "pandas>=2.0.0",
        "scikit-learn>=1.2.0",
        "pydantic>=2.0.0",
        "requests>=2.28.0",
    ],
)
