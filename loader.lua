--!nonstrict
--[[
	CELESTIAL HUB — Loader de validação (client-side)

	Fluxo:
	  1. Lê getgenv().Usuario (usuário aleatório) e getgenv().Key (Key_...)
	  2. Coleta UserId + HWID (gethwid / RbxAnalyticsService:GetClientId)
	  3. Assina o corpo da requisição com HMAC-SHA256 e envia POST para /validar
	  4. Ao receber resposta da host, mostra um aviso no canto da tela
	  5. O servidor valida key, expiração e HWID e devolve o código Luau
	  6. Verifica timestamp + assinatura (obrigatórios em TODA resposta) e
	     executa com loadstring()

	A key gerada pelo /keyr é a Key de resgate (formato Key_...); no primeiro
	resgate o servidor gera a Key de execução (mesmo formato Key_...). Só a
	Key de execução vai para o Loader do Roblox.

	O GitHub do script NÃO aparece aqui: o token e o repositório ficam só no
	servidor. AVISO: HTTP puro expõe key e segredo na rede — ative TLS no
	servidor (HTTPS_CERT/HTTPS_KEY) e use REQUIRE_HTTPS = true em produção.
]]

-- ============================================================
-- 1. CONFIGURAÇÃO (edite somente estas linhas)
-- ============================================================
local CONFIG = {
	APP_NAME = "CELESTIAL HUB",

	-- URL do seu host (endpoint /validar do servidor de validação).
	API_URL = "http://78.154.103.33:13808/validar",

	-- Mesmo valor de SHARED_SECRET no host/.env do servidor.
	SHARED_SECRET = "830e22dd75800e8431ed1e05495082e59bfafc90e601831415404c90dcb12849",

	-- Tentativas extras em caso de falha de rede (não repete 401/403).
	RETRIES = 2,

	-- Tolerância (segundos) para o timestamp da resposta do servidor.
	MAX_CLOCK_SKEW = 300,

	-- Se false, falha de rede apenas avisa no console em vez de dar Kick.
	KICK_ON_NETWORK_ERROR = true,

	-- Se true, recusa API_URL sem https:// (recomendado em produção).
	REQUIRE_HTTPS = false,

	-- Limite do corpo da resposta (bytes) antes de decodificar o JSON.
	MAX_RESPONSE_BYTES = 4194304,

	VERSION = "1.1.0",
}

-- ============================================================
-- 2. AMBIENTE E SERVIÇOS
-- ============================================================
local Players = game:GetService("Players")
local HttpService = game:GetService("HttpService")

local LocalPlayer = Players.LocalPlayer
if not LocalPlayer then
	local ok, player = pcall(function()
		return Players:WaitForChild("LocalPlayer", 10)
	end)
	if ok then
		LocalPlayer = player
	end
end

-- getgenv() quando existir; senão _G.
local ENV = _G
do
	local ok, genv = pcall(function()
		if type(getgenv) == "function" then
			return getgenv()
		end
		return nil
	end)
	if ok and type(genv) == "table" then
		ENV = genv
	end
end

-- ============================================================
-- 3. CRIPTOGRAFIA (SHA-256 + HMAC-SHA256 em Luau puro)
--    Bloco isolado: os testes extraem daqui para validar vetores.
-- ============================================================
--@crypto:begin
local Crypto = {}
do
	local band, bor, bxor, bnot = bit32.band, bit32.bor, bit32.bxor, bit32.bnot
	local rshift, rrotate = bit32.rshift, bit32.rrotate

	local MOD = 4294967296
	local K = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	}

	local function u32(n)
		return n % MOD
	end

	local function be32(n)
		n = n % MOD
		return string.char(
			math.floor(n / 16777216) % 256,
			math.floor(n / 65536) % 256,
			math.floor(n / 256) % 256,
			n % 256
		)
	end

	function Crypto.sha256Raw(message)
		local len = #message
		local bitLen = len * 8
		local high = math.floor(bitLen / MOD)
		local low = bitLen % MOD
		local padLen = (55 - len) % 64
		local data = message .. "\128" .. string.rep("\0", padLen) .. be32(high) .. be32(low)

		local h0, h1, h2, h3 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
		local h4, h5, h6, h7 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
		local w = {}

		for offset = 1, #data, 64 do
			for i = 1, 16 do
				local p = offset + (i - 1) * 4
				local b1, b2, b3, b4 = string.byte(data, p, p + 3)
				w[i] = ((b1 * 256 + b2) * 256 + b3) * 256 + b4
			end

			for i = 17, 64 do
				local x = w[i - 15]
				local y = w[i - 2]
				local s0 = bxor(rrotate(x, 7), rrotate(x, 18), rshift(x, 3))
				local s1 = bxor(rrotate(y, 17), rrotate(y, 19), rshift(y, 10))
				w[i] = u32(w[i - 16] + s0 + w[i - 7] + s1)
			end

			local a, b, c, d = h0, h1, h2, h3
			local e, f, g, h = h4, h5, h6, h7

			for i = 1, 64 do
				local s1 = bxor(rrotate(e, 6), rrotate(e, 11), rrotate(e, 25))
				local ch = bxor(band(e, f), band(bnot(e), g))
				local t1 = u32(h + s1 + ch + K[i] + w[i])

				local s0 = bxor(rrotate(a, 2), rrotate(a, 13), rrotate(a, 22))
				local maj = bxor(band(a, b), band(a, c), band(b, c))
				local t2 = u32(s0 + maj)

				h = g
				g = f
				f = e
				e = u32(d + t1)
				d = c
				c = b
				b = a
				a = u32(t1 + t2)
			end

			h0 = u32(h0 + a)
			h1 = u32(h1 + b)
			h2 = u32(h2 + c)
			h3 = u32(h3 + d)
			h4 = u32(h4 + e)
			h5 = u32(h5 + f)
			h6 = u32(h6 + g)
			h7 = u32(h7 + h)
		end

		return be32(h0) .. be32(h1) .. be32(h2) .. be32(h3)
			.. be32(h4) .. be32(h5) .. be32(h6) .. be32(h7)
	end

	local function xorWithByte(text, byte)
		local out = {}
		for i = 1, #text do
			out[i] = string.char(bxor(string.byte(text, i), byte))
		end
		return table.concat(out)
	end

	function Crypto.hmacRaw(key, message)
		if #key > 64 then
			key = Crypto.sha256Raw(key)
		end
		key = key .. string.rep("\0", 64 - #key)
		local inner = Crypto.sha256Raw(xorWithByte(key, 0x36) .. message)
		return Crypto.sha256Raw(xorWithByte(key, 0x5c) .. inner)
	end

	function Crypto.sha256Hex(message)
		return (Crypto.sha256Raw(message):gsub(".", function(ch)
			return string.format("%02x", string.byte(ch))
		end))
	end

	function Crypto.hmacHex(key, message)
		return (Crypto.hmacRaw(key, message):gsub(".", function(ch)
			return string.format("%02x", string.byte(ch))
		end))
	end

	-- Comparação em tempo constante (evita vazar quantos bytes bateram).
	function Crypto.secureEquals(a, b)
		if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
			return false
		end
		local diff = 0
		for i = 1, #a do
			diff = bor(diff, bxor(string.byte(a, i), string.byte(b, i)))
		end
		return diff == 0
	end
end
--@crypto:end

-- ============================================================
-- 4. DETECÇÃO DO EXECUTOR
-- ============================================================
local HTTP_CANDIDATES = {
	{ "syn", "request" },
	{ "http", "request" },
	{ "fluxus", "request" },
	{ "http_request" },
	{ "request" },
}

local function lookupFunction(root, path)
	local ok, fn = pcall(function()
		local node = root
		for i = 1, #path - 1 do
			node = node[path[i]]
			if type(node) ~= "table" then
				return nil
			end
		end
		return node[path[#path]]
	end)
	if ok and type(fn) == "function" then
		return fn
	end
	return nil
end

local HTTP_FN
local function getHttpFunction()
	if HTTP_FN then
		return HTTP_FN
	end
	for _, path in HTTP_CANDIDATES do
		HTTP_FN = lookupFunction(ENV, path) or lookupFunction(_G, path)
		if HTTP_FN then
			return HTTP_FN
		end
	end
	return nil
end

local function trim(value)
	return value:match("^%s*(.-)%s*$") or value
end

local function readCredential(name)
	local names = { name, name:lower() }
	for _, keyName in names do
		local value = ENV[keyName]
		if type(value) == "string" and trim(value) ~= "" then
			return trim(value)
		end
	end
	local auth = ENV.Auth or ENV.auth
	if type(auth) == "table" then
		for _, keyName in names do
			local value = auth[keyName]
			if type(value) == "string" and trim(value) ~= "" then
				return trim(value)
			end
		end
	end
	return nil
end

local function getHwid()
	if type(ENV.gethwid) == "function" then
		local ok, value = pcall(ENV.gethwid)
		if ok and type(value) == "string" and #value > 0 then
			return value
		end
	end

	local ok, service = pcall(function()
		return game:GetService("RbxAnalyticsService")
	end)
	if ok and service then
		local okId, clientId = pcall(function()
			return service:GetClientId()
		end)
		if okId and type(clientId) == "string" and #clientId > 0 then
			return clientId
		end
	end

	return "desconhecido"
end

-- ============================================================
-- 5. ERRO / KICK
-- ============================================================
local function report(reason, networkError)
	local message = string.format("[%s] %s", CONFIG.APP_NAME, reason)
	warn(message)

	if networkError and not CONFIG.KICK_ON_NETWORK_ERROR then
		return
	end

	local player = LocalPlayer or Players.LocalPlayer
	if player then
		pcall(function()
			player:Kick(message)
		end)
	end
end

-- ============================================================
-- 6. AVISO VISUAL (canto superior direito)
-- ============================================================
local function getNoticeParents()
	local candidates = {}

	local huiFn = type(gethui) == "function" and gethui or ENV.gethui
	if type(huiFn) == "function" then
		local ok, hui = pcall(huiFn)
		if ok and typeof(hui) == "Instance" then
			table.insert(candidates, hui)
		end
	end

	local okCore, core = pcall(function()
		return game:GetService("CoreGui")
	end)
	if okCore and typeof(core) == "Instance" then
		table.insert(candidates, core)
	end

	local player = LocalPlayer or Players.LocalPlayer
	if player then
		local okGui, playerGui = pcall(function()
			return player:WaitForChild("PlayerGui", 10)
		end)
		if okGui and typeof(playerGui) == "Instance" then
			table.insert(candidates, playerGui)
		end
	end

	return candidates
end

local function createVerifyNotice()
	local ok, notice = pcall(function()
		local parents = getNoticeParents()
		if #parents == 0 then
			return nil
		end

		local gui = Instance.new("ScreenGui")
		gui.Name = "CelestialVerifyNotice"
		gui.ResetOnSpawn = false
		gui.IgnoreGuiInset = true
		gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
		gui.DisplayOrder = 100

		local frame = Instance.new("Frame")
		frame.Name = "Toast"
		frame.AnchorPoint = Vector2.new(1, 0)
		frame.Position = UDim2.new(1, -14, 0, 14)
		frame.Size = UDim2.fromOffset(300, 66)
		frame.BackgroundColor3 = Color3.fromRGB(18, 16, 14)
		frame.BackgroundTransparency = 0.05
		frame.BorderSizePixel = 0
		frame.Parent = gui

		local corner = Instance.new("UICorner")
		corner.CornerRadius = UDim.new(0, 10)
		corner.Parent = frame

		local stroke = Instance.new("UIStroke")
		stroke.Color = Color3.fromRGB(245, 184, 50)
		stroke.Thickness = 1
		stroke.Transparency = 0.4
		stroke.ApplyStrokeMode = Enum.ApplyStrokeMode.Border
		stroke.Parent = frame

		local accent = Instance.new("Frame")
		accent.Name = "Accent"
		accent.Position = UDim2.new(0, 10, 0, 10)
		accent.Size = UDim2.new(0, 4, 1, -20)
		accent.BackgroundColor3 = Color3.fromRGB(245, 184, 50)
		accent.BorderSizePixel = 0
		accent.Parent = frame

		local accentCorner = Instance.new("UICorner")
		accentCorner.CornerRadius = UDim.new(1, 0)
		accentCorner.Parent = accent

		local title = Instance.new("TextLabel")
		title.Name = "Title"
		title.Position = UDim2.new(0, 24, 0, 9)
		title.Size = UDim2.new(1, -38, 0, 16)
		title.BackgroundTransparency = 1
		title.Font = Enum.Font.GothamBold
		title.Text = CONFIG.APP_NAME
		title.TextColor3 = Color3.fromRGB(245, 184, 50)
		title.TextSize = 11
		title.TextXAlignment = Enum.TextXAlignment.Left
		title.TextYAlignment = Enum.TextYAlignment.Center
		title.Parent = frame

		local status = Instance.new("TextLabel")
		status.Name = "Status"
		status.Position = UDim2.new(0, 24, 0, 26)
		status.Size = UDim2.new(1, -38, 0, 30)
		status.BackgroundTransparency = 1
		status.Font = Enum.Font.Gotham
		status.Text = "Sua key está sendo verificada..."
		status.TextColor3 = Color3.fromRGB(255, 255, 255)
		status.TextSize = 14
		status.TextWrapped = true
		status.TextXAlignment = Enum.TextXAlignment.Left
		status.TextYAlignment = Enum.TextYAlignment.Center
		status.Parent = frame

		local attached = false
		for _, parent in ipairs(parents) do
			local existing = parent:FindFirstChild("CelestialVerifyNotice")
			if existing then
				pcall(function()
					existing:Destroy()
				end)
			end
			local okParent = pcall(function()
				gui.Parent = parent
			end)
			if okParent and gui.Parent == parent then
				attached = true
				break
			end
		end
		if not attached then
			gui:Destroy()
			return nil
		end

		local alive = true
		return {
			setStatus = function(text, color)
				if not alive then
					return
				end
				status.Text = text
				if color then
					status.TextColor3 = color
					stroke.Color = color
				end
			end,
			destroy = function()
				if not alive then
					return
				end
				alive = false
				pcall(function()
					gui:Destroy()
				end)
			end,
		}
	end)

	if ok and type(notice) == "table" then
		return notice
	end
	return nil
end

local function noticeResult(notice, success)
	if not notice then
		return
	end

	if success then
		pcall(notice.setStatus, "Key verificada!", Color3.fromRGB(126, 224, 148))
		pcall(task.delay, 1.2, function()
			pcall(notice.destroy)
		end)
	else
		pcall(notice.setStatus, "Verificação recusada.", Color3.fromRGB(255, 120, 120))
		pcall(task.delay, 2.5, function()
			pcall(notice.destroy)
		end)
	end
end

-- ============================================================
-- 7. HTTP + VERIFICAÇÃO DE ASSINATURA
-- ============================================================
local function httpPost(body, signature, timestamp)
	local request = getHttpFunction()
	if not request then
		return nil, "nenhuma função HTTP encontrada (use um executor com request/syn.request)"
	end

	local headers = {
		["Content-Type"] = "application/json",
		["X-Signature"] = signature,
		["X-Timestamp"] = timestamp,
		["User-Agent"] = CONFIG.APP_NAME .. "/" .. CONFIG.VERSION,
	}

	local lastError
	for attempt = 1, CONFIG.RETRIES + 1 do
		local ok, response = pcall(request, {
			Url = CONFIG.API_URL,
			Method = "POST",
			Headers = headers,
			Body = body,
		})

		if ok and type(response) == "table" then
			local status = response.StatusCode or response.statusCode or response.Status or response.status
			local responseBody = response.Body or response.body
			if type(responseBody) == "string" and #responseBody > CONFIG.MAX_RESPONSE_BYTES then
				return nil, "resposta grande demais do servidor"
			end
			if type(status) == "number" and type(responseBody) == "string" then
				return { status = status, body = responseBody }
			end
			lastError = "resposta HTTP inválida"
		elseif ok then
			lastError = "resposta HTTP inválida"
		else
			lastError = tostring(response)
		end

		if attempt <= CONFIG.RETRIES then
			task.wait(1.5 * attempt)
		end
	end

	return nil, lastError or "falha de rede"
end

local function verifySignature(primary, timestamp, signature)
	if type(primary) ~= "string" or type(timestamp) ~= "string" or type(signature) ~= "string" then
		return false
	end

	local seconds = tonumber(timestamp)
	if not seconds then
		return false
	end
	if math.abs(os.time() - seconds) > CONFIG.MAX_CLOCK_SKEW then
		return false
	end

	local expected = Crypto.hmacHex(CONFIG.SHARED_SECRET, primary .. "|" .. timestamp)
	return Crypto.secureEquals(expected, signature)
end

-- ============================================================
-- 8. FLUXO PRINCIPAL
-- ============================================================
local function run()
	local apiUrl = tostring(CONFIG.API_URL or "")
	if CONFIG.REQUIRE_HTTPS and not apiUrl:match("^https://") then
		report("CONFIG.REQUIRE_HTTPS está ativo e a API_URL não usa https://.")
		return
	end
	if not apiUrl:match("^https://") then
		warn(string.format(
			"[%s] AVISO: API_URL sem HTTPS expõe sua Key na rede; ative TLS no servidor e use REQUIRE_HTTPS = true.",
			CONFIG.APP_NAME
		))
	end

	local usuario = readCredential("Usuario")
	local key = readCredential("Key")
	if not usuario or not key then
		report("defina getgenv().Usuario e getgenv().Key antes de executar.")
		return
	end

	local loader = loadstring or ENV.loadstring
	if type(loader) ~= "function" then
		report("loadstring indisponível neste executor.")
		return
	end

	local player = LocalPlayer or Players.LocalPlayer
	if not player then
		report("não foi possível identificar o jogador local.")
		return
	end

	local payload = {
		usuario = usuario,
		key = key,
		userId = tostring(player.UserId),
		hwid = getHwid(),
		ts = tostring(os.time()),
		app = CONFIG.APP_NAME,
		version = CONFIG.VERSION,
	}

	local okEncode, body = pcall(function()
		return HttpService:JSONEncode(payload)
	end)
	if not okEncode or type(body) ~= "string" then
		report("falha ao montar a requisição.")
		return
	end

	local signature = Crypto.hmacHex(CONFIG.SHARED_SECRET, body)
	local response, networkError = httpPost(body, signature, payload.ts)
	if not response then
		report("falha de conexão com o servidor: " .. tostring(networkError), true)
		return
	end

	-- A host respondeu: mostra o aviso no canto da tela enquanto a key é conferida.
	local notice = createVerifyNotice()
	local function failAfterResponse(message)
		noticeResult(notice, false)
		report(message)
	end

	local okDecode, data = pcall(function()
		return HttpService:JSONDecode(response.body)
	end)
	if not okDecode or type(data) ~= "table" then
		failAfterResponse("resposta inválida do servidor.")
		return
	end

	if data.ok ~= true then
		local reason = type(data.motivo) == "string"
			and data.motivo
			or ("validação recusada (HTTP " .. tostring(response.status) .. ").")

		local signed = type(data.ts) == "string" and type(data.sig) == "string"
		if not signed or not verifySignature(reason, data.ts, data.sig) then
			reason = "a resposta do servidor não pôde ser verificada."
		end

		failAfterResponse(reason)
		return
	end

	local code = data.code
	if type(code) ~= "string" or #code == 0 then
		failAfterResponse("o servidor não retornou o código do script.")
		return
	end

	if not verifySignature(code, data.ts, data.sig) then
		failAfterResponse("assinatura da resposta inválida (possível interceptação).")
		return
	end

	local chunk, compileError = loader(code, "=CELESTIAL_HUB")
	if not chunk then
		failAfterResponse("falha ao compilar o script: " .. tostring(compileError))
		return
	end

	noticeResult(notice, true)

	local okRun, runtimeError = pcall(chunk)
	if not okRun then
		warn(string.format("[%s] erro em runtime: %s", CONFIG.APP_NAME, tostring(runtimeError)))
	end
end

run()
