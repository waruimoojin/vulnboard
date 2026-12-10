# ADR 0001 · Construire un projet de zéro

**Statut** : acceptée · **Date** : 2026-12-03

## Contexte

L'objectif est de démontrer des compétences DevSecOps concrètes. Une option était d'ajouter des contrôles de sécurité à une application existante (TalentConnect, une plateforme de recrutement MERN).

## Décision

Construire une nouvelle application, VulnBoard, dont le sujet est lui-même la sécurité : elle centralise les résultats des scanners du pipeline qui la construit.

## Conséquences

- ✅ Projet entièrement original, conçu « secure by design » dès la première ligne, avec un threat model écrit avant le code.
- ✅ Le sujet permet de défendre à la fois la sécurité applicative (le code) et la sécurité du pipeline.
- ✅ Démonstration forte : l'outil affiche ses propres vulnérabilités.
- ⚠️ Plus de travail : l'application doit être écrite en plus du pipeline. Le périmètre fonctionnel est donc volontairement réduit.
