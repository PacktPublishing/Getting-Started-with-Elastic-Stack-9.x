# Chapter 2 – Creating a deployment with the Elastic Cloud provider (ECH or ECE)
# Set EC_API_KEY before running terraform init and terraform apply.
# For ECE, you can instead set EC_USERNAME and EC_PASSWORD.
terraform {
  required_providers {
    ec = {
      source  = "elastic/ec"
      version = "~> 0.13.0"
    }
  }
}
provider "ec" {
  # Authentication from Environment Variables
  # ECE additionally requires an ECE installation endpoint
  # endpoint = "https://ece.example.com:12443"
  # ECE installations with a self-signed certificate also require this
  # insecure = true
}
resource "ec_deployment" "example" {
  name                   = "example"
  version                = "9.4.2"
  region                 = "us-east-1"
  deployment_template_id = "aws-storage-optimized"
  elasticsearch = {
    hot = {
      size        = "8g"
      zone_count  = 2
      autoscaling = {}
    }
  }
  kibana = {
    size       = "1g"
    zone_count = 1
  }
}
