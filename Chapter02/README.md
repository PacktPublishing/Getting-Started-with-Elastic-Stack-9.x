# Chapter 2: Installing, Deploying, and Configuring Your Elastic Cluster

Configuration files and commands for building the lab cluster used throughout the book: three Elasticsearch nodes and Kibana. Replace placeholders such as `<node_enrollment_token>` and the example `172.16.0.x` addresses with values from your own lab environment. The commands are pinned to 9.4.2, the version used in the book.

| File or folder | Description |
| -------------- | ----------- |
| `install-es.sh` | Installing Elasticsearch from the Elastic APT repository and adding nodes to the cluster |
| `install-kb.sh` | Installing Kibana from the Elastic APT repository and enrolling it with the cluster |
| `elasticsearch.yml` | Example configuration for the first Elasticsearch node, after security auto-configuration |
| `kibana.yml` | Example Kibana configuration, after enrollment |
| `docker/docker-install.sh` | Deploying the lab with Docker |
| [`eck`](eck) | Elasticsearch and Kibana manifests for deploying the lab with ECK |
| `terraform/ec-deployment/main.tf` | Creating a deployment with the Elastic Cloud Terraform provider |
| `terraform/elasticstack-index/main.tf` | Creating an index with the Elastic Stack Terraform provider |

The install scripts are a sequence of steps, not scripts to run in one go: some steps run on the first node only and some on each new node.
