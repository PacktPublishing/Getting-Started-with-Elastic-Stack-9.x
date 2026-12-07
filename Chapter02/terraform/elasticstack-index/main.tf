# Chapter 2 – Creating an index with the Elastic Stack provider
# Set ELASTICSEARCH_ENDPOINTS, and either ELASTICSEARCH_API_KEY or
# ELASTICSEARCH_USERNAME and ELASTICSEARCH_PASSWORD, before running
# terraform init and terraform apply.
terraform {
  required_providers {
    elasticstack = {
      source  = "elastic/elasticstack"
      version = "~> 0.16.0"
    }
  }
}
provider "elasticstack" {
  # Authentication and connectivity from Environment Variables
}
resource "elasticstack_elasticsearch_index" "products" {
  name = "products"
  mappings = jsonencode({
    properties = {
      name = {
        type = "text"
      }
      price = {
        type = "float"
      }
    }
  })
}
