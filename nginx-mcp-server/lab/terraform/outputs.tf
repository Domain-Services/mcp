output "instance_id" {
  description = "Lab EC2 instance id — quote this in the validation report."
  value       = aws_instance.nginx.id
}

output "public_ip" {
  description = "Public address for SSH from the approved CIDR."
  value       = aws_instance.nginx.public_ip
}

output "private_ip" {
  description = "Private address; the fixture upstreams bind here."
  value       = aws_instance.nginx.private_ip
}

output "region" {
  value = var.region
}

output "bootstrap_user" {
  description = "Account the AMI creates for the initial Ansible run."
  value       = "ubuntu"
}

output "bootstrap_key_path" {
  description = "Private key for the bootstrap account, when Terraform generated one."
  # Absolute: the harness runs ssh from tests/, not from this directory, and a
  # relative path silently becomes "Identity file not accessible".
  value = var.public_key_path == "" ? abspath(local_sensitive_file.lab_key[0].filename) : abspath(var.public_key_path)
}

output "ansible_inventory" {
  description = "Paste into lab/ansible/inventory.ini, or use `terraform output -raw ansible_inventory > ../ansible/inventory.ini`."
  value       = <<-EOT
    [lab]
    nginx-lab ansible_host=${aws_instance.nginx.public_ip} ansible_user=ubuntu ansible_ssh_private_key_file=${var.public_key_path == "" ? abspath("${path.module}/.lab-key") : var.public_key_path}

    [lab:vars]
    lab_private_ip=${aws_instance.nginx.private_ip}
  EOT
}

output "host_key_scan_command" {
  description = "Run this and append the result to the MCP's known_hosts — verify it out of band first."
  value       = "ssh-keyscan -t ed25519 ${aws_instance.nginx.public_ip}"
}
