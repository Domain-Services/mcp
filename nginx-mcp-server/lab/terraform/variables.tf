variable "region" {
  description = "AWS region for the disposable lab."
  type        = string
}

variable "allowed_ssh_cidr" {
  description = <<-EOT
    The single CIDR permitted to reach port 22 — the test runner's public
    address, as /32. There is no default on purpose: an unset value would
    otherwise become an open SSH port on the internet.

    Find yours with:  curl -s https://checkip.amazonaws.com
  EOT
  type        = string

  validation {
    condition = (
      var.allowed_ssh_cidr != "0.0.0.0/0" &&
      !startswith(var.allowed_ssh_cidr, "0.0.0.0") &&
      can(cidrhost(var.allowed_ssh_cidr, 0))
    )
    error_message = "allowed_ssh_cidr must be a specific CIDR, never 0.0.0.0/0. Use your runner's address as a /32."
  }
}

variable "name_prefix" {
  description = "Prefix for every resource name, so the lab is identifiable and easy to destroy."
  type        = string
  default     = "nginx-mcp-lab"
}

variable "instance_type" {
  description = "Small is sufficient: this runs one nginx and one toy upstream."
  type        = string
  default     = "t3.micro"
}

variable "vpc_cidr" {
  description = "CIDR for the lab's own VPC. It does not peer with anything."
  type        = string
  default     = "10.90.0.0/16"
}

variable "public_key_path" {
  description = <<-EOT
    Optional path to an existing SSH public key to install for the bootstrap
    (`ec2-user`/`ubuntu`) account. Leave empty to have Terraform generate a
    throwaway keypair and write the private key to lab/terraform/.lab-key
    (mode 0600, git-ignored).
  EOT
  type        = string
  default     = ""
}

variable "existing_vpc_id" {
  description = <<-EOT
    Use a pre-existing VPC instead of creating one, together with
    existing_subnet_id. Leave empty to create a dedicated VPC (the default and
    the better isolation).

    This exists because many AWS Organizations deny ec2:CreateVpc through a
    service control policy, which makes the dedicated-VPC path impossible
    regardless of the caller's own IAM permissions. In that case, point the lab
    at the account's designated sandbox network.

    What the lab still creates and destroys in that mode: one security group,
    one key pair, one instance. It modifies nothing that already exists.
  EOT
  type        = string
  default     = ""
}

variable "existing_subnet_id" {
  description = <<-EOT
    Subnet for the instance when existing_vpc_id is set. It must be able to
    assign a public IP (the instance is reached over SSH from
    allowed_ssh_cidr), and must belong to existing_vpc_id.
  EOT
  type        = string
  default     = ""
}

variable "ssh_ingress_enabled" {
  description = "Set false after provisioning to close port 22 entirely while the lab idles."
  type        = bool
  default     = true
}
