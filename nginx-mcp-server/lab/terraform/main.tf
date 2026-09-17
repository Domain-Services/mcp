# Disposable single-instance lab for nginx-mcp-server integration tests.
#
# Two network modes:
#
#   default                  Its own VPC, subnet, IGW and route table. Nothing is
#                            shared with anything that already exists.
#   existing_vpc_id set      An instance and a security group inside a network
#                            that already exists. Nothing pre-existing is
#                            modified — the lab still only adds resources it can
#                            destroy. Needed where an AWS Organizations service
#                            control policy denies ec2:CreateVpc, which no amount
#                            of IAM permission can override.
#
# Either way `terraform destroy` removes exactly what this file created.
#
# SSH ingress is restricted to var.allowed_ssh_cidr, which cannot be 0.0.0.0/0.
# Nothing else is reachable from outside: the lab's own HTTP listeners are for
# the instance itself to talk to, not the internet.

data "aws_availability_zones" "available" {
  state = "available"
}

# Either the lab builds its own network, or it is pointed at an existing one.
locals {
  create_network = var.existing_vpc_id == ""
  vpc_id         = local.create_network ? aws_vpc.lab[0].id : var.existing_vpc_id
  subnet_id      = local.create_network ? aws_subnet.lab[0].id : var.existing_subnet_id
}

# Ubuntu 22.04 LTS — a stock distribution nginx, which is the point: this server
# must work against an ordinary package install, not a bespoke build.
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  count = local.create_network ? 1 : 0

  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.name_prefix}-vpc" }
}

resource "aws_internet_gateway" "lab" {
  count = local.create_network ? 1 : 0

  vpc_id = aws_vpc.lab[0].id
  tags   = { Name = "${var.name_prefix}-igw" }
}

resource "aws_subnet" "lab" {
  count = local.create_network ? 1 : 0

  vpc_id                  = aws_vpc.lab[0].id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 1)
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = { Name = "${var.name_prefix}-subnet" }
}

resource "aws_route_table" "lab" {
  count = local.create_network ? 1 : 0

  vpc_id = aws_vpc.lab[0].id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab[0].id
  }

  tags = { Name = "${var.name_prefix}-rt" }
}

resource "aws_route_table_association" "lab" {
  count = local.create_network ? 1 : 0

  subnet_id      = aws_subnet.lab[0].id
  route_table_id = aws_route_table.lab[0].id
}

resource "aws_security_group" "lab" {
  name        = "${var.name_prefix}-sg"
  description = "SSH from the test runner only; no inbound HTTP from the internet."
  vpc_id      = local.vpc_id

  tags = { Name = "${var.name_prefix}-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  count = var.ssh_ingress_enabled ? 1 : 0

  security_group_id = aws_security_group.lab.id
  description       = "SSH from the approved test-runner address only"
  cidr_ipv4         = var.allowed_ssh_cidr
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

# The fixture vhosts and the toy upstream are reached from the instance itself
# (127.0.0.1 and the instance's own private IP). Nothing needs to enter from
# outside, so nothing may.
resource "aws_vpc_security_group_ingress_rule" "self_http" {
  security_group_id            = aws_security_group.lab.id
  description                  = "Instance-to-itself HTTP/HTTPS for fixture upstreams"
  referenced_security_group_id = aws_security_group.lab.id
  from_port                    = 0
  to_port                      = 65535
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.lab.id
  description       = "Package installation during provisioning"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------

resource "tls_private_key" "lab" {
  count     = var.public_key_path == "" ? 1 : 0
  algorithm = "ED25519"
}

resource "local_sensitive_file" "lab_key" {
  count           = var.public_key_path == "" ? 1 : 0
  content         = tls_private_key.lab[0].private_key_openssh
  filename        = "${path.module}/.lab-key"
  file_permission = "0600"
}

resource "aws_key_pair" "lab" {
  key_name   = "${var.name_prefix}-key"
  public_key = var.public_key_path == "" ? tls_private_key.lab[0].public_key_openssh : file(var.public_key_path)
}

# ---------------------------------------------------------------------------
# Instance
# ---------------------------------------------------------------------------

resource "aws_instance" "nginx" {
  ami                         = data.aws_ami.ubuntu.id
  instance_type               = var.instance_type
  subnet_id                   = local.subnet_id
  vpc_security_group_ids      = [aws_security_group.lab.id]
  key_name                    = aws_key_pair.lab.key_name
  associate_public_ip_address = true

  # IMDSv2 required. The MCP refuses metadata endpoints as probe destinations
  # regardless; requiring a session token means a confused-deputy SSRF through
  # some other component does not get a free credential either.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size           = 8
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
  }

  tags = { Name = "${var.name_prefix}-nginx" }
}
