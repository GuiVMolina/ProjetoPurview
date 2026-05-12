const PRESETS = {
  cpf: "Nome: João | CPF: 529.982.247-25\nNome: Maria | CPF: 111.444.777-35\nCPF Falso | CPF: 111.111.111-11",
  email:
    "joao.silva@empresa.com.br\nsuporte@contoso.com\nemail_invalido@@dominio.com",
  card: "Visa: 4532015112830366\nMaster: 5425233430109903\nFalso: 1234567890123456",
  phone: "(11) 98765-4321\n(21) 3333-4444\n+55 (47) 99999-8888",
  mix: "ID:1 | João | CPF: 529.982.247-25 | joao@emp.com | (11) 98765-4321\nCartão: 4532015112830366",
};

function go(telaId) {
  document.getElementById("panel-scan").classList.remove("active");
  document.getElementById("panel-results").classList.remove("active");
  document.getElementById("panel-" + telaId).classList.add("active");
}

function loadP(tipo) {
  document.getElementById("input-data").value = PRESETS[tipo];
}

function clearAll() {
  document.getElementById("input-data").value = "";
  document.getElementById("audit-log").innerHTML = "";
  document.getElementById("findings-body").innerHTML = "";
  document.getElementById("masked-output").textContent = "";
  document.getElementById("r-content").style.display = "none";
  document.getElementById("r-empty").style.display = "block";
  document.getElementById("result-badge").style.display = "none";
  go("scan");
}

function addLog(mensagem, cor) {
  let logHtml = document.getElementById("audit-log");
  let hora = new Date().toLocaleTimeString("pt-BR");
  logHtml.innerHTML += `<span class="l-${cor}">[${hora}] ${mensagem}</span>\n`;
  logHtml.scrollTop = logHtml.scrollHeight;
}

function validarCPF(cpf) {
  cpf = cpf.replace(/\D/g, "");

  if (cpf.length !== 11 || cpf === "11111111111" || cpf === "22222222222") {
    return false;
  }

  let soma1 = 0;
  for (let i = 0; i < 9; i++) {
    soma1 = soma1 + parseInt(cpf[i]) * (10 - i);
  }
  let resto1 = (soma1 * 10) % 11;
  if (resto1 === 10 || resto1 === 11) resto1 = 0;
  if (resto1 !== parseInt(cpf[9])) return false;

  let soma2 = 0;
  for (let i = 0; i < 10; i++) {
    soma2 = soma2 + parseInt(cpf[i]) * (11 - i);
  }
  let resto2 = (soma2 * 10) % 11;
  if (resto2 === 10 || resto2 === 11) resto2 = 0;
  if (resto2 !== parseInt(cpf[10])) return false;

  return true;
}

function validarCartao(cartao) {
  let limpo = cartao.replace(/\D/g, "");
  if (limpo.length < 13 || limpo.length > 19) return false;

  let soma = 0;
  let dobrar = false;

  for (let i = limpo.length - 1; i >= 0; i--) {
    let numero = parseInt(limpo[i]);

    if (dobrar === true) {
      numero = numero * 2;
      if (numero > 9) numero = numero - 9;
    }

    soma = soma + numero;
    dobrar = !dobrar;
  }

  return soma % 10 === 0;
}

const REGRAS = [
  {
    idBotao: "opt-cpf",
    tipo: "CPF",
    regex: /\b\d{3}[\.\-]?\d{3}[\.\-]?\d{3}[\.\-]?\d{2}\b/g,
    validarLogica: validarCPF,
    mascararTexto: (texto) => texto.replace(/\d{3}\.\d{3}/, "***.***"),
  },
  {
    idBotao: "opt-email",
    tipo: "E-mail",
    regex: /[\w.\-]+@[\w.\-]+\.[a-z]{2,}/gi,
    validarLogica: () => true,
    mascararTexto: (texto) => texto.replace(/^(.{2}).*@/, "$1***@"),
  },
  {
    idBotao: "opt-phone",
    tipo: "Telefone",
    regex: /(?:\+55\s?)?(?:\(?\d{2}\)?\s?)?(?:9\d{4}|\d{4})[\-\s]?\d{4}/g,
    validarLogica: () => true,
    mascararTexto: (texto) => texto.replace(/\d(?=\d{4})/g, "*"),
  },
  {
    idBotao: "opt-card",
    tipo: "Cartão",
    regex: /\b(?:\d[ \-]?){13,19}\b/g,
    validarLogica: validarCartao,
    mascararTexto: (texto) =>
      texto.replace(/\D/g, "").replace(/(\d{4})\d+(\d{4})/, "$1 **** **** $2"),
  },
];

function runAudit() {
  let textoOriginal = document.getElementById("input-data").value.trim();
  if (textoOriginal === "") return;

  let querMascarar = document.getElementById("opt-mask").checked;
  let querValidar = document.getElementById("opt-validate").checked;

  document.getElementById("run-btn").disabled = true;
  document.getElementById("prog-wrap").style.display = "block";
  document.getElementById("prog-bar").style.width = "100%";

  setTimeout(() => {
    let achados = [];
    let textoProcessado = textoOriginal;

    document.getElementById("audit-log").innerHTML = "";
    addLog(
      "Auditoria iniciada. Analisando o conteúdo (Content Scan)...",
      "info",
    );

    for (let regra of REGRAS) {
      let checkbox = document.getElementById(regra.idBotao);

      if (checkbox.checked === true) {
        let capturas = textoOriginal.match(regra.regex) || [];
        let unicos = [...new Set(capturas)];

        for (let item of unicos) {
          let dadoEValido = true;

          if (querValidar === true) {
            dadoEValido = regra.validarLogica(item);
          }

          let dadoMascarado = regra.mascararTexto(item);

          achados.push({
            tipo: regra.tipo,
            original: item,
            mascarado: dadoMascarado,
            valido: dadoEValido,
          });

          addLog(
            `${regra.tipo}: ${dadoMascarado} — ${dadoEValido ? "True Positive (Confirmado)" : "False Positive (Descartado)"}`,
            dadoEValido ? "ok" : "warn",
          );

          if (querMascarar === true) {
            textoProcessado = textoProcessado.replace(
              item,
              `[${regra.tipo}: ${dadoMascarado}]`,
            );
          }
        }
      }
    }

    let dadosReais = achados.filter((item) => item.valido === true);

    let qtdValidos = dadosReais.length;

    let nivel = "none";
    if (qtdValidos > 0 && qtdValidos <= 3) nivel = "low";
    if (qtdValidos >= 4) nivel = "high";

    let rotuloDLP = "PÚBLICO";
    if (qtdValidos >= 1) rotuloDLP = "CONFIDENCIAL";
    if (qtdValidos >= 4) rotuloDLP = "ALTAMENTE RESTRITO";

    let temCartao = dadosReais.some((item) => item.tipo === "Cartão");
    if (temCartao === true) {
      rotuloDLP = "SEGREDO";
    }

    addLog(
      `Rótulo de Sensibilidade Aplicado (Auto-labeling): ${rotuloDLP}`,
      qtdValidos > 0 ? "err" : "ok",
    );

    let totalAchados = achados.length;
    let falsosPositivos = totalAchados - qtdValidos;

    document.getElementById("metrics-row").innerHTML = `
      <div class="metric"><div class="metric-num">${totalAchados}</div><div class="metric-label">Descobertas Brutas</div></div>
      <div class="metric"><div class="metric-num" style="color:${qtdValidos > 0 ? "var(--red)" : ""}">${qtdValidos}</div><div class="metric-label">True Positives (PII)</div></div>
      <div class="metric"><div class="metric-num">${falsosPositivos}</div><div class="metric-label">Falsos Positivos</div></div>
      <div class="metric"><div class="metric-num"><span class="risk-pill risk-${nivel}">${rotuloDLP}</span></div><div class="metric-label">Rótulo / Risco</div></div>`;

    let htmlTabela = "";

    if (achados.length === 0) {
      htmlTabela =
        '<tr><td colspan="4" style="text-align:center">Nenhuma violação de política detectada.</td></tr>';
    } else {
      for (let a of achados) {
        let classeTag = "tag-cpf";
        if (a.tipo === "E-mail") classeTag = "tag-email";
        if (a.tipo === "Telefone") classeTag = "tag-phone";
        if (a.tipo === "Cartão") classeTag = "tag-card";

        let spanValido = a.valido
          ? '<span class="tag-ok">✓ Confirmado</span>'
          : '<span class="tag-fail">✗ Alarme Falso</span>';

        htmlTabela += `
          <tr>
            <td><span class="tag ${classeTag}">${a.tipo}</span></td>
            <td>${a.original}</td>
            <td>${a.mascarado}</td>
            <td>${spanValido}</td>
          </tr>`;
      }
    }

    document.getElementById("findings-body").innerHTML = htmlTabela;

    document.getElementById("masked-output").textContent = textoProcessado;

    document.getElementById("r-empty").style.display = "none";
    document.getElementById("r-content").style.display = "block";
    document.getElementById("result-badge").style.display = "";

    document.getElementById("prog-wrap").style.display = "none";
    document.getElementById("prog-bar").style.width = "0";
    document.getElementById("run-btn").disabled = false;

    go("results");
  }, 1000);
}
