ShareGuard  |  v0.1.0  |  Français

Vérifiez que les fichiers ne contiennent pas d’informations sensibles avant de les partager

Utilisez un dossier local sur un ordinateur 64 bits fonctionnant sous Windows 10 ou 11. L'application lit les fichiers texte et les entrées ZIP prises en charge sur votre ordinateur sans les extraire sur le disque.

──────────────────────────────
Téléchargement et notes de mise à jour

https://github.com/BC-0217/ShareGuard/releases/tag/v0.1.0

Comparez le hachage SHA-256 de l'archive avec la somme de contrôle publiée avant de l'extraire.

──────────────────────────────
Avant de commencer

Téléchargez l’archive Windows, extrayez-la et lancez le programme ci-dessous. L’interface s’affiche initialement en coréen. Vous pouvez passer à l’anglais dans le menu.

ShareGuard/ShareGuard.exe

──────────────────────────────
Premiers pas

1. Ajoutez un fichier ou un dossier. Sélectionnez la copie que vous comptez réellement partager, puis lancez l’analyse.
   파일 추가 / 폴더 추가 → 점검 시작

2. Les résultats affichent des identifiants et des numéros de ligne plutôt que des valeurs confidentielles. Sélectionnez un élément détecté et confirmez l’avertissement pour afficher son emplacement.
   선택 항목 위치 보기

3. Vérifiez la liste des éléments ignorés, même si aucune correspondance n'apparaît. Supprimez les données sensibles de la copie, recréez l'archive si nécessaire et relancez l'analyse.
   점검하지 못한 항목

4. Pour enregistrer un rapport sans les valeurs d’origine, choisissez un nouveau fichier JSON. Les fichiers existants ne sont pas écrasés.
   JSON 보고서 저장

Exemple de ligne de commande : remplacez PATH par un fichier ou un répertoire local.
.\cli\shareguard.exe scan "PATH" --json

──────────────────────────────
Comment interpréter les résultats

0  —  Terminé, aucune correspondance. Cela ne constitue pas une garantie de sécurité.
1  —  Terminé, informations potentiellement sensibles détectées.
2  —  Incomplet. Vérifiez les droits d'accès, la taille des fichiers et les formats d'archive.
3  —  Annulé.
4  —  Erreur. Vérifiez les arguments et la destination du rapport.

──────────────────────────────
Limites

Les entrées chiffrées, les archives imbriquées, les images et le texte contenus dans des documents PDF ou Office ne sont pas analysés. Cet outil ne détecte pas les logiciels malveillants et ne valide pas les identifiants.

──────────────────────────────
Exemples et référence technique

https://github.com/BC-0217/ShareGuard#readme

Traduit avec DeepL.
