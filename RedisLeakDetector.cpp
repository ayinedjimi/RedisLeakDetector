/*******************************************************************************
 * RedisLeakDetector - Détecteur d'instances Redis exposées sans authentification
 *
 * Développé par: Ayi NEDJIMI Consultants
 * Date: 2025
 *
 * Description:
 *   Détecte les instances Redis exposées sans authentification permettant
 *   l'exécution de commandes dangereuses. Utilise le protocole RESP (Redis
 *   Serialization Protocol) pour communiquer avec le serveur.
 *
 * AVERTISSEMENT LEGAL:
 *   Cet outil est fourni UNIQUEMENT pour des environnements LAB-CONTROLLED.
 *   L'utilisation sur des systèmes non autorisés est STRICTEMENT INTERDITE.
 *   L'utilisateur assume l'entière responsabilité légale de l'usage de ce logiciel.
 *
 ******************************************************************************/

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <commctrl.h>
#include <thread>
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <ctime>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

// IDs des contrôles
#define IDC_LISTVIEW        1001
#define IDC_EDIT_TARGET     1002
#define IDC_BTN_SCAN        1003
#define IDC_BTN_EXPORT      1004
#define IDC_STATUSBAR       1005

// Structure pour un résultat Redis
struct RedisInstance {
    std::wstring ipPort;
    std::wstring version;
    std::wstring authStatus;
    std::wstring dangerousCommands;
    std::wstring notes;
};

// Variables globales
HWND g_hMainWindow = nullptr;
HWND g_hListView = nullptr;
HWND g_hEditTarget = nullptr;
HWND g_hStatusBar = nullptr;
std::vector<RedisInstance> g_instances;
std::wstring g_logPath;

// Fonction de logging
void LogMessage(const std::wstring& message) {
    std::wofstream logFile(g_logPath, std::ios::app);
    if (logFile.is_open()) {
        time_t now = time(nullptr);
        wchar_t timeStr[64];
        struct tm timeInfo;
        localtime_s(&timeInfo, &now);
        wcsftime(timeStr, sizeof(timeStr) / sizeof(wchar_t), L"%Y-%m-%d %H:%M:%S", &timeInfo);
        logFile << L"[" << timeStr << L"] " << message << std::endl;
    }
}

// Fonction pour obtenir le chemin de log
std::wstring GetLogPath() {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logPath = tempPath;
    logPath += L"WinTools_RedisLeakDetector_log.txt";
    return logPath;
}

// Mettre à jour la barre de statut
void UpdateStatus(const std::wstring& status) {
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)status.c_str());
    }
    LogMessage(status);
}

// Ajouter une instance à la ListView
void AddInstanceToListView(const RedisInstance& instance) {
    LVITEMW lvi = { 0 };
    lvi.mask = LVIF_TEXT;
    lvi.iItem = ListView_GetItemCount(g_hListView);

    // IP:Port
    lvi.iSubItem = 0;
    lvi.pszText = const_cast<LPWSTR>(instance.ipPort.c_str());
    int index = ListView_InsertItem(g_hListView, &lvi);

    // Version
    ListView_SetItemText(g_hListView, index, 1, const_cast<LPWSTR>(instance.version.c_str()));

    // État d'authentification
    ListView_SetItemText(g_hListView, index, 2, const_cast<LPWSTR>(instance.authStatus.c_str()));

    // Commandes dangereuses
    ListView_SetItemText(g_hListView, index, 3, const_cast<LPWSTR>(instance.dangerousCommands.c_str()));

    // Notes
    ListView_SetItemText(g_hListView, index, 4, const_cast<LPWSTR>(instance.notes.c_str()));
}

// Convertir std::string vers std::wstring
std::wstring StringToWString(const std::string& str) {
    if (str.empty()) return L"";
    int size = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, nullptr, 0);
    std::wstring wstr(size - 1, 0);
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, &wstr[0], size);
    return wstr;
}

// Convertir std::wstring vers std::string
std::string WStringToString(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int size = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string str(size - 1, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &str[0], size, nullptr, nullptr);
    return str;
}

// Envoyer une commande Redis et recevoir la réponse (RESP protocol)
std::string SendRedisCommand(SOCKET sock, const std::string& command) {
    // Envoyer la commande
    int bytesSent = send(sock, command.c_str(), static_cast<int>(command.length()), 0);
    if (bytesSent == SOCKET_ERROR) {
        return "";
    }

    // Recevoir la réponse
    char buffer[4096] = { 0 };
    int bytesReceived = recv(sock, buffer, sizeof(buffer) - 1, 0);
    if (bytesReceived <= 0) {
        return "";
    }

    return std::string(buffer, bytesReceived);
}

// Parser une réponse RESP simple
std::string ParseRespSimple(const std::string& resp) {
    if (resp.empty()) return "";

    // RESP types:
    // + : Simple string
    // - : Error
    // : : Integer
    // $ : Bulk string
    // * : Array

    if (resp[0] == '+') {
        // Simple string: +OK\r\n
        size_t end = resp.find("\r\n");
        if (end != std::string::npos) {
            return resp.substr(1, end - 1);
        }
    } else if (resp[0] == '-') {
        // Error: -ERR ...\r\n
        size_t end = resp.find("\r\n");
        if (end != std::string::npos) {
            return resp.substr(1, end - 1);
        }
    } else if (resp[0] == '$') {
        // Bulk string: $6\r\nfoobar\r\n or $-1\r\n (null)
        size_t firstNewline = resp.find("\r\n");
        if (firstNewline != std::string::npos) {
            int length = atoi(resp.substr(1, firstNewline - 1).c_str());
            if (length == -1) return "(null)";
            if (length >= 0) {
                size_t dataStart = firstNewline + 2;
                if (dataStart + length <= resp.length()) {
                    return resp.substr(dataStart, length);
                }
            }
        }
    }

    return resp;
}

// Extraire la version Redis de la réponse INFO
std::string ExtractRedisVersion(const std::string& infoResp) {
    size_t versionPos = infoResp.find("redis_version:");
    if (versionPos != std::string::npos) {
        size_t start = versionPos + 14; // longueur de "redis_version:"
        size_t end = infoResp.find("\r\n", start);
        if (end != std::string::npos) {
            return infoResp.substr(start, end - start);
        }
    }
    return "Inconnue";
}

// Scanner une instance Redis
void ScanRedisInstance(const std::wstring& target) {
    UpdateStatus(L"Scan de " + target + L"...");

    // Parser IP:Port
    std::string targetStr = WStringToString(target);
    size_t colonPos = targetStr.find(':');
    std::string ip = targetStr.substr(0, colonPos);
    std::string portStr = (colonPos != std::string::npos) ? targetStr.substr(colonPos + 1) : "6379";
    int port = atoi(portStr.c_str());

    if (port == 0) port = 6379;

    RedisInstance instance;
    instance.ipPort = target;
    instance.version = L"N/A";
    instance.authStatus = L"Échec de connexion";
    instance.dangerousCommands = L"N/A";
    instance.notes = L"";

    // Initialiser Winsock
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        instance.notes = L"Erreur WSAStartup";
        g_instances.push_back(instance);
        AddInstanceToListView(instance);
        return;
    }

    // Créer le socket
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        instance.notes = L"Erreur création socket";
        WSACleanup();
        g_instances.push_back(instance);
        AddInstanceToListView(instance);
        return;
    }

    // Timeout de connexion
    DWORD timeout = 3000; // 3 secondes
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));

    // Résoudre l'adresse
    struct sockaddr_in serverAddr = { 0 };
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(static_cast<u_short>(port));
    inet_pton(AF_INET, ip.c_str(), &serverAddr.sin_addr);

    // Connexion
    if (connect(sock, (struct sockaddr*)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR) {
        instance.notes = L"Connexion refusée ou timeout";
        closesocket(sock);
        WSACleanup();
        g_instances.push_back(instance);
        AddInstanceToListView(instance);
        return;
    }

    instance.authStatus = L"Connecté";

    // Commande INFO
    std::string infoCmd = "*1\r\n$4\r\nINFO\r\n";
    std::string infoResp = SendRedisCommand(sock, infoCmd);

    if (!infoResp.empty()) {
        std::string version = ExtractRedisVersion(infoResp);
        instance.version = StringToWString(version);

        // Vérifier si la réponse contient une erreur d'authentification
        if (infoResp.find("NOAUTH") != std::string::npos) {
            instance.authStatus = L"AUTH requise";
            instance.notes = L"Authentification requise (bon signe)";
        } else {
            instance.authStatus = L"Pas d'AUTH";
            instance.notes = L"VULNÉRABLE: Pas d'authentification!";
        }
    }

    // Tester CONFIG GET requirepass (seulement si pas d'auth requise)
    if (instance.authStatus == L"Pas d'AUTH") {
        std::string configCmd = "*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$11\r\nrequirepass\r\n";
        std::string configResp = SendRedisCommand(sock, configCmd);

        if (!configResp.empty() && configResp.find("NOAUTH") == std::string::npos) {
            std::string parsed = ParseRespSimple(configResp);
            if (parsed.empty() || parsed == "(null)" || parsed == "") {
                instance.dangerousCommands = L"CONFIG accessible";
                instance.notes += L" | requirepass vide";
            } else {
                instance.dangerousCommands = L"CONFIG accessible";
                instance.notes += L" | requirepass configuré";
            }
        }

        // Tester CONFIG GET dir (NE PAS MODIFIER)
        std::string dirCmd = "*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$3\r\ndir\r\n";
        std::string dirResp = SendRedisCommand(sock, dirCmd);

        if (!dirResp.empty() && dirResp.find("NOAUTH") == std::string::npos) {
            if (instance.dangerousCommands == L"N/A") {
                instance.dangerousCommands = L"CONFIG GET accessible";
            }
            instance.notes += L" | CONFIG GET dir OK (risque écriture arbitraire)";
        }
    }

    closesocket(sock);
    WSACleanup();

    g_instances.push_back(instance);
    AddInstanceToListView(instance);

    std::wstringstream logMsg;
    logMsg << L"Scan terminé: " << target << L" - Auth: " << instance.authStatus;
    LogMessage(logMsg.str());
}

// Thread de scan
void ScanThread() {
    wchar_t target[256];
    GetWindowTextW(g_hEditTarget, target, 256);

    if (wcslen(target) == 0) {
        UpdateStatus(L"Erreur: Veuillez spécifier une cible (IP:Port)");
        EnableWindow(GetDlgItem(g_hMainWindow, IDC_BTN_SCAN), TRUE);
        return;
    }

    ListView_DeleteAllItems(g_hListView);
    g_instances.clear();

    ScanRedisInstance(target);

    std::wstringstream status;
    status << L"Scan terminé. " << g_instances.size() << L" instance(s) testée(s).";
    UpdateStatus(status.str());

    EnableWindow(GetDlgItem(g_hMainWindow, IDC_BTN_SCAN), TRUE);
}

// Exporter vers CSV
void ExportToCSV() {
    wchar_t fileName[MAX_PATH] = L"RedisLeakDetector_Export.csv";
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWindow;
    ofn.lpstrFilter = L"Fichiers CSV (*.csv)\0*.csv\0Tous les fichiers (*.*)\0*.*\0";
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = L"Exporter les résultats Redis";
    ofn.Flags = OFN_OVERWRITEPROMPT;
    ofn.lpstrDefExt = L"csv";

    if (GetSaveFileNameW(&ofn)) {
        std::ofstream csvFile(fileName, std::ios::binary | std::ios::trunc);
        if (csvFile.is_open()) {
            // BOM UTF-8
            const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
            csvFile.write(reinterpret_cast<const char*>(bom), sizeof(bom));

            // Header
            csvFile << "IP:Port,Version,Auth,DangerousCommands,Notes\n";

            // Données
            for (const auto& instance : g_instances) {
                std::string line = WStringToString(instance.ipPort) + "," +
                                  WStringToString(instance.version) + "," +
                                  WStringToString(instance.authStatus) + "," +
                                  WStringToString(instance.dangerousCommands) + "," +
                                  WStringToString(instance.notes) + "\n";
                csvFile << line;
            }

            csvFile.close();
            UpdateStatus(L"Export CSV réussi: " + std::wstring(fileName));
            MessageBoxW(g_hMainWindow, L"Export CSV réussi!", L"Succès", MB_OK | MB_ICONINFORMATION);
        } else {
            UpdateStatus(L"Erreur: Impossible de créer le fichier CSV");
            MessageBoxW(g_hMainWindow, L"Erreur lors de l'export!", L"Erreur", MB_OK | MB_ICONERROR);
        }
    }
}

// Initialiser la ListView
void InitListView(HWND hwnd) {
    g_hListView = GetDlgItem(hwnd, IDC_LISTVIEW);

    // Style
    DWORD style = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
    ListView_SetExtendedListViewStyle(g_hListView, style);

    // Colonnes
    LVCOLUMNW lvc = { 0 };
    lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;

    lvc.cx = 150;
    lvc.pszText = const_cast<LPWSTR>(L"IP:Port");
    ListView_InsertColumn(g_hListView, 0, &lvc);

    lvc.cx = 100;
    lvc.pszText = const_cast<LPWSTR>(L"Version");
    ListView_InsertColumn(g_hListView, 1, &lvc);

    lvc.cx = 120;
    lvc.pszText = const_cast<LPWSTR>(L"Auth");
    ListView_InsertColumn(g_hListView, 2, &lvc);

    lvc.cx = 180;
    lvc.pszText = const_cast<LPWSTR>(L"Commandes Dangereuses");
    ListView_InsertColumn(g_hListView, 3, &lvc);

    lvc.cx = 350;
    lvc.pszText = const_cast<LPWSTR>(L"Notes");
    ListView_InsertColumn(g_hListView, 4, &lvc);
}

// Procédure de fenêtre
LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
        case WM_CREATE: {
            // Champ cible
            CreateWindowExW(0, L"STATIC", L"Cible (IP:Port):", WS_CHILD | WS_VISIBLE,
                           10, 10, 100, 20, hwnd, nullptr, nullptr, nullptr);
            g_hEditTarget = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"127.0.0.1:6379",
                                           WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                           120, 10, 250, 20, hwnd, (HMENU)IDC_EDIT_TARGET, nullptr, nullptr);

            // Boutons
            CreateWindowExW(0, L"BUTTON", L"Scanner",
                           WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                           390, 10, 100, 25, hwnd, (HMENU)IDC_BTN_SCAN, nullptr, nullptr);

            CreateWindowExW(0, L"BUTTON", L"Exporter CSV",
                           WS_CHILD | WS_VISIBLE,
                           510, 10, 120, 25, hwnd, (HMENU)IDC_BTN_EXPORT, nullptr, nullptr);

            // ListView
            CreateWindowExW(0, WC_LISTVIEW, L"",
                           WS_CHILD | WS_VISIBLE | LVS_REPORT | WS_BORDER,
                           10, 50, 880, 480, hwnd, (HMENU)IDC_LISTVIEW, nullptr, nullptr);

            InitListView(hwnd);

            // Barre de statut
            g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAME, nullptr,
                                          WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                          0, 0, 0, 0, hwnd, (HMENU)IDC_STATUSBAR, nullptr, nullptr);

            UpdateStatus(L"Prêt. Entrez l'IP:Port d'une instance Redis (ex: 192.168.1.100:6379)");
            return 0;
        }

        case WM_SIZE: {
            if (g_hStatusBar) {
                SendMessageW(g_hStatusBar, WM_SIZE, 0, 0);
            }
            return 0;
        }

        case WM_COMMAND: {
            switch (LOWORD(wParam)) {
                case IDC_BTN_SCAN: {
                    EnableWindow(GetDlgItem(hwnd, IDC_BTN_SCAN), FALSE);
                    std::thread(ScanThread).detach();
                    break;
                }
                case IDC_BTN_EXPORT: {
                    ExportToCSV();
                    break;
                }
            }
            return 0;
        }

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }

    return DefWindowProcW(hwnd, uMsg, wParam, lParam);
}

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser le log
    g_logPath = GetLogPath();
    LogMessage(L"=== RedisLeakDetector démarré ===");

    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(icex);
    icex.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icex);

    // Enregistrer la classe de fenêtre
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"RedisLeakDetectorClass";
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wc.hIconSm = LoadIcon(nullptr, IDI_APPLICATION);

    RegisterClassExW(&wc);

    // Créer la fenêtre
    g_hMainWindow = CreateWindowExW(
        0,
        L"RedisLeakDetectorClass",
        L"RedisLeakDetector - Détection Instances Redis Exposées - Ayi NEDJIMI Consultants",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 920, 600,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!g_hMainWindow) {
        LogMessage(L"Erreur: Impossible de créer la fenêtre principale");
        return 1;
    }

    ShowWindow(g_hMainWindow, nCmdShow);
    UpdateWindow(g_hMainWindow);

    // Boucle de messages
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    LogMessage(L"=== RedisLeakDetector terminé ===");
    return (int)msg.wParam;
}
