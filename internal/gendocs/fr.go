package main

// translation is the French title and description of a check's docs page.
type translation struct {
	name, description string
}

// fr holds the French docs of every reportable check, keyed by check ID.
// TestTranslations_CoverEveryCheck fails when a check has none.
var fr = map[string]translation{
	"firebase.apikeys.gcp_overexposure": {
		"Surexposition du projet GCP (IAM trop large)",
		"Des droits IAM trop larges au niveau du projet ne sont pas observables en boîte noire. Point à vérifier manuellement, sauf si un autre contrôle a démontré un privilège excessif en pratique.",
	},
	"firebase.apikeys.service_account_in_repo": {
		"google-services.json / GoogleService-Info.plist dans un dépôt public",
		"Détecter un google-services.json ou GoogleService-Info.plist commité relève de l'analyse de secrets (SAST), hors du périmètre DAST. Point à vérifier manuellement avec un scan de secrets ; voir APIK-005 pour la variante servie en ligne.",
	},
	"firebase.apikeys.service_account_key_exposed": {
		"Clé de compte de service Admin SDK servie publiquement",
		"Un chemin connu sur Hosting (/serviceAccountKey.json, /firebase-adminsdk*.json, /.env, /config.json) renvoie une clé de compte de service GCP (private_key / client_email / type: service_account). Critique ; le contenu de la clé est entièrement masqué.",
	},
	"firebase.apikeys.unrestricted_api_key": {
		"Clé d'API sans restriction",
		"La clé d'API Web Firebase est acceptée depuis un Referer HTTP arbitraire sans API_KEY_HTTP_REFERRER_BLOCKED ni API_KEY_SERVICE_BLOCKED : elle n'a aucune restriction de référent, d'application ou de service. Une clé web publique est normale ; l'absence de restrictions est le problème.",
	},
	"firebase.apikeys.web_config_in_js": {
		"Configuration web intégrée au JavaScript client",
		"La configuration web Firebase intégrée au JavaScript client est attendue et sert à la reconnaissance. Ce contrôle ne signale que les cas où la configuration servie divulgue en plus des éléments inattendus, comme des champs de compte de service.",
	},
	"firebase.appcheck.debug_token_in_prod": {
		"Jeton de débogage App Check laissé en production",
		"Un jeton ou fournisseur de débogage App Check laissé actif dans un build de production contourne App Check, mais ce n'est pas observable en boîte noire. Point à vérifier manuellement.",
	},
	"firebase.appcheck.not_enabled_any": {
		"App Check activé sur aucun service",
		"Chaque backend testé (Firestore, RTDB, Storage, Remote Config) a répondu à un client hors application n'envoyant aucun jeton X-Firebase-AppCheck : App Check n'est appliqué nulle part et n'importe quel script ou bot peut atteindre ces services.",
	},
	"firebase.appcheck.partial_enforcement_gap": {
		"Application partielle d'App Check",
		"App Check est appliqué sur certains services mais pas sur d'autres (par exemple sur Firestore mais pas sur Storage ni Remote Config). Cette incohérence laisse les services non protégés accessibles aux clients hors application.",
	},
	"firebase.auth.account_enumeration": {
		"Énumération de comptes via des erreurs distinctes",
		"Les points de terminaison d'authentification distinguent les e-mails enregistrés des autres (EMAIL_NOT_FOUND contre INVALID_PASSWORD, ou l'indicateur « registered » de createAuthUri), ce qui permet à un attaquant d'énumérer les comptes. Seuls des identifiants aléatoires et jetables sont testés.",
	},
	"firebase.auth.anonymous_auth_enabled": {
		"Authentification anonyme activée",
		"accounts:signUp sans identifiants renvoie un jeton d'identité : l'authentification anonyme est activée et ouverte. Le risque est faible en soi, mais devient élevé si un jeton anonyme donne accès à des données protégées.",
	},
	"firebase.auth.appcheck_not_enforced": {
		"App Check non appliqué sur les points de terminaison d'authentification",
		"Les appels REST à Identity Toolkit réussissent depuis un client hors application sans jeton X-Firebase-AppCheck : App Check n'est pas appliqué sur l'authentification. Voir aussi la synthèse App Check.",
	},
	"firebase.auth.dynamic_links_deprecated": {
		"Firebase Dynamic Links obsolète dans l'authentification",
		"Firebase Dynamic Links est en fin de vie. Si les URL d'action e-mail ou de redirection de l'authentification utilisent page.link ou *.app.goo.gl, migrez-les. Point à vérifier manuellement.",
	},
	"firebase.auth.email_verification_not_enforced": {
		"Vérification de l'e-mail non exigée avant l'accès aux données",
		"Un compte fraîchement créé et non vérifié obtient un jeton d'identité et écrit dans le magasin de données configuré : la vérification de l'e-mail n'est pas exigée avant l'accès aux données.",
	},
	"firebase.auth.email_verified_missing_rules": {
		"email_verified absent des règles",
		"Variante côté règles d'AUTH-002 : les règles ne vérifient pas request.auth.token.email_verified. Dédupliquée à partir des tests de jetons non vérifiés de chaque magasin de données.",
	},
	"firebase.auth.google_signin_no_domain": {
		"Connexion Google sans restriction de domaine",
		"La connexion Google est activée ; si une restriction de domaine hébergé est attendue (--expected-domain), n'importe quel compte Google peut s'inscrire. Résultat incertain sans indication de domaine.",
	},
	"firebase.auth.no_bruteforce_ratelimit": {
		"Pas de limitation des tentatives de connexion",
		"Des connexions répétées avec un mauvais mot de passe pour un compte connu ne sont pas freinées (ni TOO_MANY_ATTEMPTS_TRY_LATER ni captcha) après un nombre limité d'essais, ce qui permet l'attaque par force brute des identifiants.",
	},
	"firebase.auth.oauth_open_redirect": {
		"Redirection ouverte OAuth / continueUri non validé",
		"accounts:createAuthUri accepte un continueUri ou une redirection vers un hôte contrôlé par l'attaquant hors de la liste autorisée au lieu de répondre UNAUTHORIZED_DOMAIN, ce qui permet une redirection ouverte OAuth.",
	},
	"firebase.auth.overprivileged_custom_token": {
		"signInWithCustomToken trop privilégié",
		"L'échange d'un jeton personnalisé fourni par l'opérateur produit un jeton d'identité portant des claims larges (admin:true, portées génériques) : le flux de création de jetons personnalisés confie des privilèges élevés à un appelant peu fiable.",
	},
	"firebase.auth.refresh_not_revoked": {
		"Jeton d'actualisation non révoqué après changement d'identifiants",
		"Volet jeton d'actualisation du test de cycle de vie de session (AUTH-012) : si le jeton d'actualisation antérieur au changement fonctionne encore auprès du service Secure Token, les jetons d'actualisation ne sont pas révoqués au changement d'identifiants ou à la déconnexion.",
	},
	"firebase.auth.self_registration_open": {
		"Inscription libre",
		"accounts:signUp avec e-mail et mot de passe réussit : n'importe qui peut s'inscrire. C'est une vulnérabilité sur une application réservée aux invités ou aux administrateurs (--closed-signup) ; sinon c'est signalé pour confirmation.",
	},
	"firebase.auth.session_not_invalidated": {
		"Session non invalidée après changement de mot de passe",
		"Après le changement du mot de passe d'un compte via accounts:update, un jeton d'actualisation émis avant le changement s'échange encore contre de nouveaux jetons d'identité auprès du service Secure Token : les sessions existantes ne sont pas invalidées.",
	},
	"firebase.auth.sms_pumping": {
		"SMS pumping via l'authentification par téléphone",
		"L'authentification par téléphone sans limite d'envoi permet le SMS pumping (fraude aux surtaxes). BaaSGuard ne déclenche jamais de vrai SMS ; il signale l'exposition de l'authentification par téléphone pour vérification manuelle.",
	},
	"firebase.auth.weak_password_policy": {
		"Politique de mot de passe faible",
		"accounts:signUp accepte un mot de passe trivial (123456, password, aaaaaa) au lieu de répondre WEAK_PASSWORD : aucune politique de robustesse des mots de passe n'est appliquée.",
	},
	"firebase.firestore.cross_project_token": {
		"Règle Firestore auth != null trop large",
		"Firestore accepte un jeton qui ne prouve aucune propriété (jeton d'un autre projet, ou tout utilisateur authentifié ou anonyme), signe de règles trop larges qui ne vérifient que auth != null au lieu de la propriété.",
	},
	"firebase.firestore.cross_user_overwrite": {
		"Contrôle de propriété Firestore manquant",
		"Teste si un utilisateur authentifié peut écraser le document d'un autre utilisateur, signe que les règles n'imposent pas la propriété (request.auth.uid == propriétaire de la ressource).",
	},
	"firebase.firestore.email_verified_not_enforced": {
		"email_verified non exigé par Firestore",
		"Un compte fraîchement créé et non vérifié lit ou écrit des données qui devraient exiger un e-mail vérifié, signe que les règles ne vérifient pas request.auth.token.email_verified.",
	},
	"firebase.firestore.expired_test_mode": {
		"Règles Firestore du mode test expirées",
		"Une lecture et une écriture ouvertes sans authentification sont la signature concrète de règles du mode test (if request.time < timestamp.date(...)) expirées ou laissées en place.",
	},
	"firebase.firestore.field_exposure": {
		"Exposition de champs Firestore",
		"Un document lisible renvoie des champs dont les noms semblent sensibles (email, phone, token, isAdmin, stripe*), ce qui suggère l'absence de contrôle d'accès par champ là où seul un sous-ensemble devrait être visible.",
	},
	"firebase.firestore.global_public_read": {
		"Lecture publique Firestore",
		"Teste si les collections Cloud Firestore sont lisibles sans authentification, exposant les données stockées à tout le monde.",
	},
	"firebase.firestore.global_public_write": {
		"Écriture publique Firestore",
		"Teste si Cloud Firestore accepte des écritures de documents sans authentification, permettant à n'importe qui de créer ou de modifier les données stockées.",
	},
	"firebase.firestore.path_traversal": {
		"Traversée de chemin de document Firestore",
		"Des lectures avec une traversée encodée (%2e%2e%2f) dans un segment d'identifiant de document atteignent des données d'une collection voisine autrement refusées, signe que la gestion des chemins permet de sortir de la portée d'une règle.",
	},
	"firebase.firestore.recursive_wildcard": {
		"Joker récursif Firestore trop permissif",
		"L'accès à une collection parente s'étend aux sous-collections imbriquées, signature d'une règle à joker récursif trop large match /{document=**}.",
	},
	"firebase.firestore.toctou_race": {
		"Condition de course TOCTOU basée sur get() dans Firestore",
		"Des règles qui conditionnent l'accès à un get() sur un autre document peuvent être contournées par une course, mais l'exploiter réellement est destructif et peu fiable en boîte noire. Point à vérifier manuellement uniquement.",
	},
	"firebase.firestore.type_confusion": {
		"Validation Firestore limitée à l'existence (confusion de type)",
		"Écrit des documents dont les champs ont des types inattendus (objet ou tableau au lieu d'un scalaire, propriétaire sous forme de tableau contenant l'uid). Des règles qui ne vérifient que l'existence d'un champ, pas son type, acceptent des écritures qui devraient être refusées.",
	},
	"firebase.firestore.unrestricted_list": {
		"Listage Firestore sans restriction",
		"Teste si une collection Firestore peut être listée en masse sans authentification, permettant de récupérer l'ensemble des données.",
	},
	"firebase.functions.admin_sdk_broad": {
		"Admin SDK avec un compte de service trop large",
		"Une fonction utilisant l'Admin SDK avec le compte de service par défaut, trop large, peut agir sur tous les locataires. C'est une question d'IAM et de code source ; point à vérifier manuellement, sauf si un autre contrôle a démontré un privilège large en pratique.",
	},
	"firebase.functions.autoscaling_dos": {
		"Amplification des coûts par mise à l'échelle automatique",
		"Une concurrence ou un maxInstances non bornés peuvent être exploités pour un déni de service par amplification des coûts. BaaSGuard ne teste jamais la charge de la cible ; point à vérifier manuellement (maxInstances et limites de débit).",
	},
	"firebase.functions.callable_no_appcheck": {
		"App Check non appliqué sur les fonctions appelables",
		"Une fonction appelable qui répond sans jeton X-Firebase-AppCheck (comme le montre FUNC-002, qui n'en envoie aucun) peut être invoquée par des bots et des scripts hors de l'application.",
	},
	"firebase.functions.callable_no_auth": {
		"Fonction appelable n'exigeant pas context.auth",
		"Une fonction appelable (POST {\"data\":{}} sans Authorization) renvoie un résultat au lieu de {\"error\":{\"status\":\"UNAUTHENTICATED\"}} : elle n'exige pas context.auth.",
	},
	"firebase.functions.cors_misconfig": {
		"Mauvaise configuration CORS des fonctions HTTP",
		"La réponse CORS d'une fonction HTTP reflète une origine arbitraire ou combine Access-Control-Allow-Origin: * avec Access-Control-Allow-Credentials: true, ce qui permet à un site malveillant d'effectuer des appels inter-origines avec les identifiants de la victime.",
	},
	"firebase.functions.function_enumeration": {
		"Énumération des noms de Cloud Functions",
		"L'existence d'une fonction se distingue à la réponse (200/401/403 = existe, 404 = absente), ce qui permet à un attaquant de cartographier les fonctions. Indique leur nombre et un échantillon masqué.",
	},
	"firebase.functions.http_no_auth": {
		"Fonction HTTP sans authentification",
		"Une fonction HTTP onRequest exécute la logique applicative pour un appelant non authentifié (200 et non 401/403/404) : elle est accessible à tout le monde.",
	},
	"firebase.functions.prototype_pollution": {
		"Pollution de prototype / injection Node",
		"Envoyer des clés __proto__ ou constructor.prototype dans des corps JSON pollue des propriétés par défaut qui ressortent dans les réponses, signe d'une fusion d'objets non sûre dans une fonction Node. Mode agressif uniquement, marqueurs inoffensifs, nombre limité.",
	},
	"firebase.functions.query_injection": {
		"Injection dans des requêtes Firestore à partir d'entrées non assainies",
		"Des marqueurs d'injection dans des paramètres utilisés par des requêtes provoquent des fuites d'erreurs ou des changements de comportement, signe d'une construction de requêtes non assainie. Mode agressif uniquement, charges inoffensives, aucune extraction de données.",
	},
	"firebase.functions.secrets_in_errors": {
		"Secrets divulgués dans les erreurs des fonctions",
		"Déclencher un chemin d'erreur avec une entrée malformée renvoie un corps de réponse contenant des éléments ressemblant à des secrets (clés d'API, clés privées, chaînes de connexion). Les valeurs sont masquées avant le rapport.",
	},
	"firebase.functions.ssrf": {
		"SSRF via la récupération d'une URL fournie par l'utilisateur",
		"Une fonction récupère une URL fournie par l'utilisateur pointant vers un collaborateur contrôlé par l'attaquant (ou les métadonnées du cloud), provoquant des requêtes côté serveur. Mode agressif uniquement ; seul l'hôte hors bande fourni par l'opérateur est sondé.",
	},
	"firebase.functions.trigger_loop": {
		"Boucle infinie de déclencheurs",
		"Des fonctions déclenchées par des écritures peuvent former une boucle et engendrer une facturation incontrôlée. Impossible à tester sans risque en boîte noire ; point à vérifier manuellement (déclencheurs d'écriture en cascade).",
	},
	"firebase.hosting.init_json_leak": {
		"Configuration /__/firebase/init.json",
		"GET /__/firebase/init.json renvoie la configuration web Firebase. C'est standard et utile à la reconnaissance et à la configuration automatique ; signalé uniquement s'il expose plus que la configuration web publique standard (par exemple des champs de compte de service).",
	},
	"firebase.hosting.missing_security_headers": {
		"En-têtes de sécurité manquants",
		"La réponse Hosting n'a pas un ou plusieurs en-têtes de sécurité de base (Content-Security-Policy, X-Frame-Options/frame-ancestors, Strict-Transport-Security, X-Content-Type-Options).",
	},
	"firebase.hosting.no_cdn_rate_limit": {
		"Pas de limitation de débit sur le CDN",
		"Un Hosting derrière un CDN peut être une cible d'amplification DDoS, mais BaaSGuard ne fait jamais de test de charge. Point à vérifier manuellement uniquement.",
	},
	"firebase.hosting.rewrite_auth_bypass": {
		"Réécriture firebase.json contournant l'authentification",
		"Une route qui devrait exiger une authentification est servie (200) sans authentification, ce que peut provoquer une réécriture générique ou SPA dans firebase.json. La configuration n'est pas lisible directement, donc le résultat est incertain.",
	},
	"firebase.remoteconfig.conditional_values_exposed": {
		"Valeurs conditionnelles exposées aux clients anonymes",
		"Une récupération Remote Config avec un contexte client minimal ou vide renvoie des paramètres : des valeurs destinées à des audiences ou conditions précises fuient vers un appelant sans condition.",
	},
	"firebase.remoteconfig.fetch_no_appcheck": {
		"Récupération Remote Config sans App Check",
		"Le point de terminaison firebase:fetch de Remote Config renvoie des paramètres de configuration à un client hors application qui n'envoie aucun jeton X-Firebase-AppCheck : App Check n'est pas appliqué sur Remote Config.",
	},
	"firebase.remoteconfig.no_parameter_validation": {
		"Valeurs Remote Config modifiables par le client",
		"Les valeurs Remote Config sont modifiables par le client par conception, donc toute décision de sécurité fondée sur elles est risquée. Point à vérifier manuellement recommandant une application côté serveur ; aucun test actif.",
	},
	"firebase.remoteconfig.sensitive_parameters": {
		"Paramètres sensibles dans Remote Config",
		"Un paramètre Remote Config récupéré ressemble à un identifiant ou à un interrupteur d'urgence (clé d'API, secret, jeton, motifs bearer/AIza, URL avec identifiants) qui ne devrait pas parvenir aux clients. Les valeurs sont masquées dans les preuves.",
	},
	"firebase.rtdb.cascade_trap": {
		"Piège de cascade RTDB",
		"Un nœud enfant profond est lisible exactement comme son parent, signe qu'aucune règle enfant ne restreint un parent permissif : le piège de la cascade des règles RTDB.",
	},
	"firebase.rtdb.indexon_sensitive": {
		".indexOn RTDB révélant des champs sensibles interrogeables",
		"Une requête orderBy sur un champ d'apparence sensible renvoie 200 au lieu de 400 « Index not defined », ce qui implique que le champ est indexé et interrogeable. Indicateur incertain d'un .indexOn révélateur.",
	},
	"firebase.rtdb.missing_validate": {
		".validate RTDB manquant",
		"Quand les écritures sont ouvertes, des données de structure inattendue (tableau au lieu d'objet, chaîne surdimensionnée, mauvais types) sont acceptées, signe de règles .validate manquantes.",
	},
	"firebase.rtdb.no_read_rate_limit": {
		"Export complet RTDB en une seule requête",
		"Une lecture de la racine sans authentification ni restriction signifie qu'un seul GET /.json renverrait l'arbre entier. BaaSGuard confirme le risque par une lecture superficielle et ne récupère jamais l'arbre complet.",
	},
	"firebase.rtdb.root_public_read": {
		"Lecture publique de la racine RTDB",
		"Teste si la racine de la Realtime Database est lisible sans authentification. Les règles RTDB s'appliquent en cascade : une racine permissive (.read: true) expose l'arbre entier.",
	},
	"firebase.rtdb.root_public_write": {
		"Écriture publique de la racine RTDB",
		"Teste si la Realtime Database accepte des écritures sans authentification, en écrivant un canari dans un nœud isolé (jamais la racine) puis en le supprimant.",
	},
	"firebase.rtdb.shallow_enumeration": {
		"Énumération de la structure RTDB via shallow=true",
		"Un GET non authentifié avec ?shallow=true renvoie les noms des clés de premier niveau, divulguant la structure de la base même lorsque les données sont protégées.",
	},
	"firebase.rtdb.unauth_rest_endpoint": {
		"Point de terminaison REST RTDB sans authentification",
		"L'interface REST firebaseio.com/.json répond sans jeton, à l'image de l'accès par SDK. Les équipes oublient souvent que REST reflète le SDK, d'où un signalement distinct du point de terminaison .json ouvert.",
	},
	"firebase.rtdb.wildcard_overbroad": {
		"Joker $variable RTDB trop permissif",
		"Un utilisateur authentifié peut lire des nœuds voisins qui ne lui appartiennent pas sous un chemin à joker $ (par exemple users/$uid), signature d'une règle $uid qui ne contraint pas $uid == auth.uid.",
	},
	"firebase.storage.contenttype_not_validated": {
		"contentType Cloud Storage non validé (usurpation MIME)",
		"Un envoi dont le Content-Type déclaré (image/png) ne correspond pas au contenu (texte brut) est accepté, signe d'une absence de validation du type de contenu côté serveur : usurpation MIME. Mode agressif uniquement, canari inerte, supprimé.",
	},
	"firebase.storage.default_bucket_exposed": {
		"Bucket Cloud Storage par défaut accessible",
		"Le nom du bucket par défaut est public par conception, donc son exposition seule n'est pas une vulnérabilité. Confirme que le bucket de la configuration client est réellement accessible et listable (lié à STOR-001) ; à titre informatif seulement si le listage ou la lecture sont ouverts.",
	},
	"firebase.storage.insecure_download_urls": {
		"URL de téléchargement Cloud Storage de longue durée",
		"Les URL Firebase avec downloadTokens donnent un accès ouvert et durable qui n'expire pas. Quand le bucket est listable publiquement, ces URL sont découvrables et persistantes. Résultat incertain ; signale le motif, pas le contenu des fichiers.",
	},
	"firebase.storage.missing_ownership": {
		"Contrôle de propriété Cloud Storage manquant",
		"Un utilisateur authentifié peut écraser l'objet d'un autre utilisateur (envoi vers users/{autreUid}/...), signe que les règles Storage n'imposent pas la propriété sur le chemin de l'objet.",
	},
	"firebase.storage.no_cors_restriction": {
		"Pas de restriction CORS sur Cloud Storage",
		"Une requête préliminaire inter-origines sur une URL d'objet ou de listage Storage reçoit Access-Control-Allow-Origin: * (ou une origine arbitraire reflétée) : n'importe quel site peut lire les réponses Storage dans le navigateur de la victime.",
	},
	"firebase.storage.no_filesize_limit": {
		"Pas de limite de taille de fichier Cloud Storage",
		"Un unique envoi de taille plafonnée (1 Mo, non illimité) est accepté là où une petite limite est attendue, signe que les règles Storage ne limitent pas la taille des objets : vecteur de déni de service par le stockage et les coûts. Mode agressif uniquement ; objet supprimé immédiatement.",
	},
	"firebase.storage.no_filetype_validation": {
		"Pas de validation du type de fichier Cloud Storage",
		"L'envoi d'un canari inerte avec une extension dangereuse (.html, .svg) dans le propre chemin de l'appelant est accepté, signe que les règles Storage ne valident pas le type de fichier. Mode agressif uniquement, inerte et de moins de 1 Ko.",
	},
	"firebase.storage.predictable_path_enum": {
		"Énumération de chemins prévisibles Cloud Storage",
		"Des objets à des chemins prévisibles (profile.jpg, users/1/avatar.png) sont récupérables sans authentification : des fichiers privés peuvent être énumérés en devinant les chemins. Mode agressif uniquement ; récupère les métadonnées, pas le contenu, avec un plafond strict de requêtes.",
	},
	"firebase.storage.public_read_write": {
		"Lecture et écriture publiques Cloud Storage",
		"Teste si le bucket Cloud Storage est listable ou accessible en écriture sans authentification (allow read, write: if true), exposant ou acceptant des fichiers de n'importe qui.",
	},
	"firebase.storage.test_mode_rules": {
		"Règles Cloud Storage du mode test encore actives",
		"Un listage ou un envoi non authentifié qui réussit est la signature concrète de règles Storage du mode test laissées en place (if request.time < ...). Résultat incertain quant au texte des règles ; dérivé de STOR-001.",
	},
}
