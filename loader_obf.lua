--!nonstrict
-- Loader ofuscado — gerado por obfuscar_loader.py a partir da fonte limpa.
-- Não edite este arquivo; edite script/loader.lua e gere de novo.
local function __d(s)
	local k = string.byte(s, 1)
	local o = {}
	for i = 2, #s do
		o[i - 1] = string.char((string.byte(s, i) - k) % 256)
	end
	return table.concat(o)
end
local CONFIG = {
APP_NAME = __d("\010\077\079\086\079\093\094\083\075\086\042\082\095\076"),
API_URL = __d("\172\020\032\032\028\230\219\219\227\228\218\221\225\224\218\221\220\223\218\223\223\230\221\223\228\220\228\219\034\013\024\021\016\013\030"),
SHARED_SECRET = __d("\246\046\041\038\091\040\040\090\090\045\043\046\038\038\091\046\042\041\039\091\090\039\091\038\043\042\047\043\038\046\040\091\043\047\088\092\087\092\089\047\038\091\044\038\039\046\041\039\042\039\043\042\038\042\089\047\038\090\089\088\039\040\046\042\047"),
RETRIES = 2,
MAX_CLOCK_SKEW = 300,
KICK_ON_NETWORK_ERROR = true,
REQUIRE_HTTPS = false,
MAX_RESPONSE_BYTES = 4194304,
VERSION = __d("\130\179\176\179\176\178"),
}
local Players = game:GetService(__d("\001\081\109\098\122\102\115\116"))
local HttpService = game:GetService(__d("\045\117\161\161\157\128\146\159\163\150\144\146"))
local LocalPlayer = Players.LocalPlayer
if not LocalPlayer then
local ok, player = pcall(function()
return Players:WaitForChild(__d("\042\118\153\141\139\150\122\150\139\163\143\156"), 10)
end)
if ok then
LocalPlayer = player
end
end
local ENV = _G
do
local ok, genv = pcall(function()
if type(getgenv) == __d("\198\044\059\052\041\058\047\053\052") then
return getgenv()
end
return nil
end)
if ok and type(genv) == __d("\214\074\055\056\066\059") then
ENV = genv
end
end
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
local data = message .. __d("\130\002") .. string.rep(__d("\098\098"), padLen) .. be32(high) .. be32(low)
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
key = key .. string.rep(__d("\162\162"), 64 - #key)
local inner = Crypto.sha256Raw(xorWithByte(key, 0x36) .. message)
return Crypto.sha256Raw(xorWithByte(key, 0x5c) .. inner)
end
function Crypto.sha256Hex(message)
return (Crypto.sha256Raw(message):gsub(__d("\102\148"), function(ch)
return string.format(__d("\115\152\163\165\235"), string.byte(ch))
end))
end
function Crypto.hmacHex(key, message)
return (Crypto.hmacRaw(key, message):gsub(__d("\234\024"), function(ch)
return string.format(__d("\075\112\123\125\195"), string.byte(ch))
end))
end
function Crypto.secureEquals(a, b)
if type(a) ~= __d("\244\103\104\102\093\098\091") or type(b) ~= __d("\183\042\043\041\032\037\030") or #a ~= #b then
return false
end
local diff = 0
for i = 1, #a do
diff = bor(diff, bxor(string.byte(a, i), string.byte(b, i)))
end
return diff == 0
end
end
local HTTP_CANDIDATES = {
{ __d("\181\040\046\035"), __d("\025\139\126\138\142\126\140\141") },
{ __d("\069\173\185\185\181"), __d("\143\001\244\000\004\244\002\003") },
{ __d("\244\090\096\105\108\105\103"), __d("\151\009\252\008\012\252\010\011") },
{ __d("\141\245\001\001\253\236\255\242\254\002\242\000\001") },
{ __d("\146\004\247\003\007\247\005\006") },
}
local function lookupFunction(root, path)
local ok, fn = pcall(function()
local node = root
for i = 1, #path - 1 do
node = node[path[i]]
if type(node) ~= __d("\149\009\246\247\001\250") then
return nil
end
end
return node[path[#path]]
end)
if ok and type(fn) == __d("\087\189\204\197\186\203\192\198\197") then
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
return value:match(__d("\084\178\121\199\126\124\130\129\125\121\199\126\120")) or value
end
local function readCredential(name)
local names = { name, name:lower() }
for _, keyName in names do
local value = ENV[keyName]
if type(value) == __d("\154\013\014\012\003\008\001") and trim(value) ~= __d("\074") then
return trim(value)
end
end
local auth = ENV.Auth or ENV.auth
if type(auth) == __d("\242\102\083\084\094\087") then
for _, keyName in names do
local value = auth[keyName]
if type(value) == __d("\115\230\231\229\220\225\218") and trim(value) ~= __d("\226") then
return trim(value)
end
end
end
return nil
end
local function getHwid()
if type(ENV.gethwid) == __d("\012\114\129\122\111\128\117\123\122") then
local ok, value = pcall(ENV.gethwid)
if ok and type(value) == __d("\127\242\243\241\232\237\230") and #value > 0 then
return value
end
end
local ok, service = pcall(function()
return game:GetService(__d("\232\058\074\096\041\086\073\084\097\092\081\075\091\059\077\090\094\081\075\077"))
end)
if ok and service then
local okId, clientId = pcall(function()
return service:GetClientId()
end)
if okId and type(clientId) == __d("\211\070\071\069\060\065\058") and #clientId > 0 then
return clientId
end
end
return __d("\210\054\055\069\053\065\064\058\055\053\059\054\065")
end
local function report(reason, networkError)
local message = string.format(__d("\092\183\129\207\185\124\129\207"), CONFIG.APP_NAME, reason)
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
local function getNoticeParents()
local candidates = {}
local huiFn = type(gethui) == __d("\198\044\059\052\041\058\047\053\052") and gethui or ENV.gethui
if type(huiFn) == __d("\230\076\091\084\073\090\079\085\084") then
local ok, hui = pcall(huiFn)
if ok and typeof(hui) == __d("\088\161\198\203\204\185\198\187\189") then
table.insert(candidates, hui)
end
end
local okCore, core = pcall(function()
return game:GetService(__d("\040\107\151\154\141\111\157\145"))
end)
if okCore and typeof(core) == __d("\183\000\037\042\043\024\037\026\028") then
table.insert(candidates, core)
end
local player = LocalPlayer or Players.LocalPlayer
if player then
local okGui, playerGui = pcall(function()
return player:WaitForChild(__d("\044\124\152\141\165\145\158\115\161\149"), 10)
end)
if okGui and typeof(playerGui) == __d("\072\145\182\187\188\169\182\171\173") then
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
local gui = Instance.new(__d("\040\123\139\154\141\141\150\111\157\145"))
gui.Name = __d("\099\166\200\207\200\214\215\204\196\207\185\200\213\204\201\220\177\210\215\204\198\200")
gui.ResetOnSpawn = false
gui.IgnoreGuiInset = true
gui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
gui.DisplayOrder = 100
local frame = Instance.new(__d("\170\240\028\011\023\015"))
frame.Name = __d("\079\163\190\176\194\195")
frame.AnchorPoint = Vector2.new(1, 0)
frame.Position = UDim2.new(1, -14, 0, 14)
frame.Size = UDim2.fromOffset(300, 66)
frame.BackgroundColor3 = Color3.fromRGB(18, 16, 14)
frame.BackgroundTransparency = 0.05
frame.BorderSizePixel = 0
frame.Parent = gui
local corner = Instance.new(__d("\099\184\172\166\210\213\209\200\213"))
corner.CornerRadius = UDim.new(0, 10)
corner.Parent = frame
local stroke = Instance.new(__d("\163\248\236\246\023\021\018\014\008"))
stroke.Color = Color3.fromRGB(245, 184, 50)
stroke.Thickness = 1
stroke.Transparency = 0.4
stroke.ApplyStrokeMode = Enum.ApplyStrokeMode.Border
stroke.Parent = frame
local accent = Instance.new(__d("\036\106\150\133\145\137"))
accent.Name = __d("\057\122\156\156\158\167\173")
accent.Position = UDim2.new(0, 10, 0, 10)
accent.Size = UDim2.new(0, 4, 1, -20)
accent.BackgroundColor3 = Color3.fromRGB(245, 184, 50)
accent.BorderSizePixel = 0
accent.Parent = frame
local accentCorner = Instance.new(__d("\201\030\018\012\056\059\055\046\059"))
accentCorner.CornerRadius = UDim.new(1, 0)
accentCorner.Parent = accent
local title = Instance.new(__d("\044\128\145\164\160\120\141\142\145\152"))
title.Name = __d("\044\128\149\160\152\145")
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
local status = Instance.new(__d("\171\255\016\035\031\247\012\013\016\023"))
status.Name = __d("\251\078\111\092\111\112\110")
status.Position = UDim2.new(0, 24, 0, 26)
status.Size = UDim2.new(1, -38, 0, 30)
status.BackgroundTransparency = 1
status.Font = Enum.Font.Gotham
status.Text = __d("\041\124\158\138\073\148\142\162\073\142\156\157\236\202\073\156\142\151\141\152\073\159\142\155\146\143\146\140\138\141\138\087\087\087")
status.TextColor3 = Color3.fromRGB(255, 255, 255)
status.TextSize = 14
status.TextWrapped = true
status.TextXAlignment = Enum.TextXAlignment.Left
status.TextYAlignment = Enum.TextYAlignment.Center
status.Parent = frame
local attached = false
for _, parent in ipairs(parents) do
local existing = parent:FindFirstChild(__d("\197\008\042\049\042\056\057\046\038\049\027\042\055\046\043\062\019\052\057\046\040\042"))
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
if ok and type(notice) == __d("\208\068\049\050\060\053") then
return notice
end
return nil
end
local function noticeResult(notice, success)
if not notice then
return
end
if success then
pcall(notice.setStatus, __d("\106\181\207\227\138\224\207\220\211\208\211\205\203\206\203\139"), Color3.fromRGB(126, 224, 148))
pcall(task.delay, 1.2, function()
pcall(notice.destroy)
end)
else
pcall(notice.setStatus, __d("\080\166\181\194\185\182\185\179\177\019\247\019\243\191\112\194\181\179\197\195\177\180\177\126"), Color3.fromRGB(255, 120, 120))
pcall(task.delay, 2.5, function()
pcall(notice.destroy)
end)
end
end
local function httpPost(body, signature, timestamp)
local request = getHttpFunction()
if not request then
return nil, __d("\080\190\181\190\184\197\189\177\112\182\197\190\019\247\019\243\191\112\152\164\164\160\112\181\190\179\191\190\196\194\177\180\177\112\120\197\195\181\112\197\189\112\181\200\181\179\197\196\191\194\112\179\191\189\112\194\181\193\197\181\195\196\127\195\201\190\126\194\181\193\197\181\195\196\121")
end
local headers = {
[__d("\180\247\035\034\040\025\034\040\225\008\045\036\025")] = __d("\117\214\229\229\225\222\216\214\233\222\228\227\164\223\232\228\227"),
[__d("\019\107\064\102\124\122\129\116\135\136\133\120")] = signature,
[__d("\033\121\078\117\138\142\134\148\149\130\142\145")] = timestamp,
[__d("\044\129\159\145\158\089\109\147\145\154\160")] = CONFIG.APP_NAME .. __d("\151\198") .. CONFIG.VERSION,
}
local lastError
for attempt = 1, CONFIG.RETRIES + 1 do
local ok, response = pcall(request, {
Url = CONFIG.API_URL,
Method = __d("\038\118\117\121\122"),
Headers = headers,
Body = body,
})
if ok and type(response) == __d("\243\103\084\085\095\088") then
local status = response.StatusCode or response.statusCode or response.Status or response.status
local responseBody = response.Body or response.body
if type(responseBody) == __d("\136\251\252\250\241\246\239") and #responseBody > CONFIG.MAX_RESPONSE_BYTES then
return nil, __d("\131\245\232\246\243\242\246\247\228\163\234\245\228\241\231\232\163\231\232\240\228\236\246\163\231\242\163\246\232\245\249\236\231\242\245")
end
if type(status) == __d("\189\043\050\042\031\034\047") and type(responseBody) == __d("\090\205\206\204\195\200\193") then
return { status = status, body = responseBody }
end
lastError = __d("\249\107\094\108\105\104\108\109\090\025\065\077\077\073\025\098\103\111\188\154\101\098\093\090")
elseif ok then
lastError = __d("\162\020\007\021\018\017\021\022\003\194\234\246\246\242\194\011\016\024\101\067\014\011\006\003")
else
lastError = tostring(response)
end
if attempt <= CONFIG.RETRIES then
task.wait(1.5 * attempt)
end
end
return nil, lastError or __d("\191\037\032\043\039\032\223\035\036\223\049\036\035\036")
end
local function verifySignature(primary, timestamp, signature)
if type(primary) ~= __d("\034\149\150\148\139\144\137") or type(timestamp) ~= __d("\115\230\231\229\220\225\218") or type(signature) ~= __d("\099\214\215\213\204\209\202") then
return false
end
local seconds = tonumber(timestamp)
if not seconds then
return false
end
if math.abs(os.time() - seconds) > CONFIG.MAX_CLOCK_SKEW then
return false
end
local expected = Crypto.hmacHex(CONFIG.SHARED_SECRET, primary .. __d("\189\057") .. timestamp)
return Crypto.secureEquals(expected, signature)
end
local function run()
local apiUrl = tostring(CONFIG.API_URL or __d("\099"))
if CONFIG.REQUIRE_HTTPS and not apiUrl:match(__d("\104\198\208\220\220\216\219\162\151\151")) then
report(__d("\034\101\113\112\104\107\105\080\116\103\115\119\107\116\103\129\106\118\118\114\117\066\135\149\150\229\195\066\131\150\139\152\145\066\135\066\131\066\099\114\107\129\119\116\110\066\144\229\197\145\066\151\149\131\066\138\150\150\146\149\092\081\081\080"))
return
end
if not apiUrl:match(__d("\079\173\183\195\195\191\194\137\126\126")) then
warn(string.format(
__d("\149\240\186\008\242\181\214\235\222\232\228\207\181\214\229\222\244\234\231\225\181\008\250\002\181\221\233\233\229\232\181\250\013\005\088\074\250\181\008\010\246\181\224\250\014\181\003\246\181\007\250\249\250\208\181\246\009\254\011\250\181\233\225\232\181\003\004\181\008\250\007\011\254\249\004\007\181\250\181\010\008\250\181\231\218\230\234\222\231\218\244\221\233\233\229\232\181\210\181\009\007\010\250\195"),
CONFIG.APP_NAME
))
end
local usuario = readCredential(__d("\133\218\248\250\230\247\238\244"))
local key = readCredential(__d("\032\107\133\153"))
if not usuario or not key then
report(__d("\128\228\229\230\233\238\225\160\231\229\244\231\229\238\246\168\169\174\213\243\245\225\242\233\239\160\229\160\231\229\244\231\229\238\246\168\169\174\203\229\249\160\225\238\244\229\243\160\228\229\160\229\248\229\227\245\244\225\242\174"))
return
end
local loader = loadstring or ENV.loadstring
if type(loader) ~= __d("\066\168\183\176\165\182\171\177\176") then
report(__d("\016\124\127\113\116\131\132\130\121\126\119\048\121\126\116\121\131\128\127\126\211\189\134\117\124\048\126\117\131\132\117\048\117\136\117\115\133\132\127\130\062"))
return
end
local player = LocalPlayer or Players.LocalPlayer
if not player then
report(__d("\154\008\093\061\009\186\000\009\003\186\010\009\013\013\093\071\016\255\006\186\003\254\255\008\014\003\000\003\253\251\012\186\009\186\004\009\001\251\254\009\012\186\006\009\253\251\006\200"))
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
if not okEncode or type(body) ~= __d("\241\100\101\099\090\095\088") then
report(__d("\149\251\246\001\253\246\181\246\004\181\002\004\003\009\246\007\181\246\181\007\250\006\010\254\008\254\088\060\088\056\004\195"))
return
end
local signature = Crypto.hmacHex(CONFIG.SHARED_SECRET, body)
local response, networkError = httpPost(body, signature, payload.ts)
if not response then
report(__d("\238\084\079\090\086\079\014\082\083\014\081\093\092\083\102\177\145\093\014\081\093\091\014\093\014\097\083\096\100\087\082\093\096\040\014") .. tostring(networkError), true)
return
end
local notice = createVerifyNotice()
local function failAfterResponse(message)
noticeResult(notice, false)
report(message)
end
local okDecode, data = pcall(function()
return HttpService:JSONDecode(response.body)
end)
if not okDecode or type(data) ~= __d("\254\114\095\096\106\099") then
failAfterResponse(__d("\251\109\096\110\107\106\110\111\092\027\100\105\113\190\156\103\100\095\092\027\095\106\027\110\096\109\113\100\095\106\109\041"))
return
end
if data.ok ~= true then
local reason = type(data.motivo) == __d("\045\160\161\159\150\155\148")
and data.motivo
or (__d("\102\220\199\210\207\202\199\041\013\041\009\213\134\216\203\201\219\217\199\202\199\134\142\174\186\186\182\134") .. tostring(response.status) .. __d("\221\006\011"))
local signed = type(data.ts) == __d("\174\033\034\032\023\028\021") and type(data.sig) == __d("\134\249\250\248\239\244\237")
if not signed or not verifySignature(reason, data.ts, data.sig) then
reason = __d("\208\049\240\066\053\067\064\063\067\068\049\240\052\063\240\067\053\066\070\057\052\063\066\240\062\147\115\063\240\064\147\132\052\053\240\067\053\066\240\070\053\066\057\054\057\051\049\052\049\254")
end
failAfterResponse(reason)
return
end
local code = data.code
if type(code) ~= __d("\167\026\027\025\016\021\014") or #code == 0 then
failAfterResponse(__d("\055\166\087\170\156\169\173\160\155\166\169\087\165\250\218\166\087\169\156\171\166\169\165\166\172\087\166\087\154\250\234\155\160\158\166\087\155\166\087\170\154\169\160\167\171\101"))
return
end
if not verifySignature(code, data.ts, data.sig) then
failAfterResponse(__d("\166\007\025\025\015\020\007\026\027\024\007\198\010\007\198\024\011\025\022\021\025\026\007\198\015\020\028\105\071\018\015\010\007\198\206\022\021\025\025\105\083\028\011\018\198\015\020\026\011\024\009\011\022\026\007\105\077\105\073\021\207\212"))
return
end
local chunk, compileError = loader(code, __d("\130\191\197\199\206\199\213\214\203\195\206\225\202\215\196"))
if not chunk then
failAfterResponse(__d("\154\000\251\006\002\251\186\251\009\186\253\009\007\010\003\006\251\012\186\009\186\013\253\012\003\010\014\212\186") .. tostring(compileError))
return
end
noticeResult(notice, true)
local okRun, runtimeError = pcall(chunk)
if not okRun then
warn(string.format(__d("\066\157\103\181\159\098\167\180\180\177\098\167\175\098\180\183\176\182\171\175\167\124\098\103\181"), CONFIG.APP_NAME, tostring(runtimeError)))
end
end
run()
