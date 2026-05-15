import argparse
import sys
from rich.console import Console
from rich.prompt import Confirm
from core.network import NetworkScanner
from core.analyzer import GeminiProvider
from core.reporter import Reporter

def display_disclaimer():
    console = Console()
    
    ascii_art = r"""[bold cyan]
    _   __     __  _____                                  ___    ____
   / | / /__  / /_/ ___/_________ _____  ____  ___  _____/   |  /  _/
  /  |/ / _ \/ __/\__ \/ ___/ __ `/ __ \/ __ \/ _ \/ ___/ /| |  / /  
 / /|  /  __/ /_ ___/ / /__/ /_/ / / / / / / /  __/ /  / ___ |_/ /   
/_/ |_/\___/\__//____/\___/\__,_/_/ /_/_/ /_/\___/_/  /_/  |_/___/   
    [/bold cyan]"""
    
    console.print(ascii_art)
    console.print("\n[bold red]!!! AVERTISSEMENT LÉGAL ET DE SÉCURITÉ !!![/bold red]")
    console.print("Cet outil est conçu STRICTEMENT à des fins éducatives et d'audit autorisé.")
    console.print("L'utilisation de ce scanner sur des systèmes ou des réseaux sans l'autorisation préalable écrite de leurs propriétaires est illégale et peut entraîner des poursuites pénales.")
    console.print("Les auteurs déclinent toute responsabilité quant à l'utilisation de cet outil.\n")
    
    return Confirm.ask("[bold yellow]Confirmez-vous que vous avez l'autorisation de scanner la cible et que vous assumez la responsabilité de vos actes ?[/bold yellow]", default=False)

def main():
    parser = argparse.ArgumentParser(description="Scanner de Vulnérabilités Réseau IA")
    parser.add_argument("target", help="L'adresse IP, le nom de domaine ou la plage réseau (ex: 192.168.1.0/24) à scanner")
    parser.add_argument("-p", "--ports", default="1-1000", help="Plage de ports à scanner (ex: '1-1024', '22,80,443')")
    parser.add_argument("-o", "--output", default="report.html", help="Fichier de sortie HTML")
    
    args = parser.parse_args()
    console = Console()

    if not display_disclaimer():
        console.print("[bold red]Scan annulé par l'utilisateur.[/bold red]")
        sys.exit(0)

    try:
        console.print(f"\n[bold blue][*][/bold blue] Initialisation du scan réseau sur {args.target}...")
        scanner = NetworkScanner()
        results = scanner.scan_target(args.target, args.ports)
        
        reporter = Reporter()
        if not results:
            console.print("[yellow]Aucun port ouvert ou service détecté.[/yellow]")
            sys.exit(0)
            
        reporter.print_scan_results(results)
        
        console.print("\n[bold blue][*][/bold blue] Lancement de l'analyse IA (Gemini)...")
        # Ensure GEMINI_API_KEY is set in environment, or handle the error
        try:
            analyzer = GeminiProvider()
            vulnerabilities = analyzer.analyze(results)
            
            console.print("\n[bold blue][*][/bold blue] Résultats de l'analyse :")
            reporter.print_vulnerabilities(vulnerabilities)
            
            reporter.export_html(args.target, vulnerabilities, args.output)
            
        except ValueError as ve:
            console.print(f"[bold red]Erreur de configuration IA :[/bold red] {str(ve)}")
            console.print("Veuillez définir la variable d'environnement GEMINI_API_KEY.")
            sys.exit(1)
        except Exception as e:
            console.print(f"[bold red]Erreur lors de l'analyse :[/bold red] {str(e)}")

    except Exception as e:
        console.print(f"[bold red]Erreur fatale :[/bold red] {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()
