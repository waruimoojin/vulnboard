# Préparer l'environnement

Tout le projet tourne sur un seul PC Windows, dans WSL2. Aucune machine virtuelle classique (VirtualBox, Proxmox) n'est nécessaire : le cluster Kubernetes tourne dans des conteneurs Docker grâce à k3d.

## Prérequis matériels

| Ressource | Minimum | Utilisé pour ce projet |
|---|---|---|
| RAM | 16 Go | 32 Go |
| Espace disque libre | 30 Go | ~263 Go sur un SSD NVMe |
| Système | Windows 10/11 avec WSL2 | Windows, WSL2, Ubuntu 24.04 |

!!! tip "Choisir le bon disque"
    Les images Docker et le cluster font beaucoup de lectures et d'écritures : placez la distribution WSL sur le **SSD le plus rapide**, et évitez un disque dur mécanique.
    Pour connaître le type des disques : `Get-PhysicalDisk | Select FriendlyName, MediaType` dans PowerShell.

## 1. WSL2 et Ubuntu

Dans PowerShell (administrateur) :

```powershell
wsl --install -d Ubuntu      # si WSL n'est pas encore installé
wsl -l -v                    # la colonne VERSION doit afficher 2
```

Déplacer la distribution sur le disque choisi (ici E:) :

```powershell
wsl --shutdown
wsl --manage Ubuntu --move E:\WSL\Ubuntu
```

Vérifier que systemd est actif dans Ubuntu (`cat /etc/wsl.conf`) :

```ini
[boot]
systemd=true
```

## 2. Docker Engine

Le projet utilise Docker Engine installé directement dans WSL, sans Docker Desktop (voir [ADR 0004](../adr/0004-docker-engine-wsl.md)).

```bash
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
sudo systemctl enable --now docker
# fermer puis rouvrir le terminal, puis :
docker run --rm hello-world
```

## 3. Outils

Les outils sont installés avec Homebrew pour Linux.

```bash
sudo apt-get update && sudo apt-get install -y build-essential procps curl file git
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
echo 'eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"' >> ~/.zshrc   # ou ~/.bashrc
source ~/.zshrc
```

```bash
# Kubernetes et infrastructure
brew install kubectl k3d helm gh
brew tap hashicorp/tap && brew install hashicorp/tap/terraform

# Sécurité
brew install trivy gitleaks hadolint cosign syft kube-bench
brew install pipx && pipx ensurepath
pipx install semgrep && pipx install checkov && pipx install pre-commit

# Développement
brew install python@3.12 node
```

| Outil | Rôle dans le projet |
|---|---|
| kubectl, k3d, helm | Créer et piloter le cluster |
| terraform | Installer la couche plateforme du cluster |
| gitleaks | Détecter les secrets dans le code |
| semgrep | Analyse statique du code (SAST) |
| trivy | Vulnérabilités des dépendances et des images |
| checkov | Erreurs de configuration dans Terraform et Kubernetes |
| hadolint | Bonnes pratiques des Dockerfiles |
| syft, cosign | SBOM et signature des images |
| kube-bench | Audit CIS du cluster |
| pre-commit | Lancer les contrôles avant chaque commit |

## 4. Cluster k3d

```bash
k3d cluster create vulnboard --servers 1 --agents 2 -p "8088:80@loadbalancer"
kubectl config current-context    # k3d-vulnboard
kubectl get nodes                 # 3 nœuds Ready
```

Les applications exposées par le cluster sont accessibles depuis Windows sur `http://localhost:8088`.

!!! warning "Port déjà utilisé ou ancien cluster"
    Si la création échoue ou si `kubectl` pointe vers une autre adresse, voir le [dépannage](../exploitation/depannage.md).

## 5. Repo et hooks

```bash
git clone https://github.com/waruimoojin/vulnboard.git && cd vulnboard
pre-commit install
```

Sur GitHub, protéger la branche `main` : *Settings → Branches* → pull request obligatoire et checks requis avant fusion.
