# infra/main.tf — PayFlow GCP Infrastructure (hardened)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 0. Dedicated private VPC (no more "default" network)
resource "google_compute_network" "payflow_vpc" {
  name                    = "payflow-vpc"
  auto_create_subnetworks = false
}

# 1. Access-log bucket (receives the invoices bucket access logs)
resource "google_storage_bucket" "payflow_access_logs" {
  # checkov:skip=CKV_GCP_62:Ce bucket EST la destination des logs d'acces ; le journaliser lui-meme creerait une boucle infinie
  name                        = "payflow-fintech-access-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# 1. GCS Bucket for merchant invoices & payment exports (private, versioned, logged)
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = google_storage_bucket.payflow_access_logs.name
  }
}

# 2. VPC Firewall: SSH only through Google IAP, PostgreSQL never exposed
resource "google_compute_firewall" "allow_ssh_from_iap" {
  name    = "payflow-allow-ssh-iap"
  network = google_compute_network.payflow_vpc.name

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Plage officielle Google Identity-Aware Proxy (pas d'acces direct depuis Internet)
  source_ranges = ["35.235.240.0/20"]
}

# 3. Cloud SQL PostgreSQL instance (private IP only, SSL enforced, backups, audit logs)
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.payflow_vpc.id
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}