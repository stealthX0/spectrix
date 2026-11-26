import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { LEXICON, lexicon, type Lang, type LexKey } from '../shared/pageRules/catalogue/lexicon';
import { analyzePage } from '../shared/pageAnalysis';
import { pageCapture as capture, pageForm as form } from './fixtures/sandbox';

/** For every lexicon entry: a lure sentence that must match and an ordinary sentence on the same topic that must not. */
const SAMPLES: Record<LexKey, Partial<Record<Lang, [lure: string, ordinary: string]>>> = {
  suspended: {
    en: ['Your account has been suspended due to unusual activity.', 'You can close your account in the settings.'],
    de: ['Ihr Konto wurde vorübergehend gesperrt.', 'Ihr Konto ist jetzt eingerichtet.'],
    fr: ['Votre compte a été suspendu suite à une activité inhabituelle.', 'Votre compte est prêt.'],
    es: ['Su cuenta ha sido bloqueada por seguridad.', 'Su cuenta está lista para usar.'],
    pt: ['Sua conta foi bloqueada temporariamente.', 'Sua conta está pronta.'],
    it: ['Il tuo account è stato sospeso.', 'Il tuo account è pronto.'],
    nl: ['Uw account is tijdelijk geblokkeerd.', 'Uw account is klaar voor gebruik.'],
    pl: ['Twoje konto zostało zablokowane.', 'Twoje konto jest gotowe.'],
    tr: ['Hesabınız askıya alındı.', 'Hesabınız hazır.'],
    ja: ['お客様のアカウントは一時的に停止されました。', 'アカウントの作成が完了しました。'],
  },
  verify: {
    en: ['Please verify your identity to continue.', 'We verify every order by hand.'],
    de: ['Bitte bestätigen Sie Ihre Identität.', 'Bitte lesen Sie die Anleitung.'],
    fr: ['Veuillez vérifier votre identité.', 'Veuillez lire les conditions.'],
    es: ['Es necesario verificar su identidad.', 'Por favor lea las condiciones.'],
    pt: ['Por favor, confirme sua identidade.', 'Por favor, leia os termos.'],
    it: ['Conferma la tua identità per continuare.', 'Leggi i termini del servizio.'],
    nl: ['Bevestig uw identiteit om door te gaan.', 'Lees de voorwaarden.'],
    ja: ['本人確認をお願いします。', 'ご利用ありがとうございます。'],
  },
  urgency: {
    en: ['Act within 24 hours or lose access.', 'Delivery takes 3 to 5 days.'],
    de: ['Bitte innerhalb von 24 Stunden reagieren.', 'Die Lieferung dauert drei Tage.'],
    fr: ['Répondez dans les 24 heures.', 'La livraison prend trois jours.'],
    es: ['Responda en las próximas 24 horas.', 'La entrega tarda tres días.'],
    pt: ['Responda nas próximas 24 horas.', 'A entrega demora três dias.'],
    it: ['Rispondi entro 24 ore.', 'La consegna richiede tre giorni.'],
    nl: ['Reageer binnen 24 uur.', 'De levering duurt drie dagen.'],
    ja: ['24時間以内にご対応ください。', '配送には3日かかります。'],
  },
  'doc-shared': {
    en: ['A document has been shared with you.', 'Our documentation is online.'],
    de: ['Max hat ein Dokument mit Ihnen geteilt.', 'Die Dokumentation ist online.'],
    fr: ['Marie a partagé un document avec vous.', 'La documentation est en ligne.'],
    es: ['Juan ha compartido un documento contigo.', 'La documentación está en línea.'],
    pt: ['Ana compartilhou um documento com você.', 'A documentação está online.'],
    it: ['Luca ha condiviso un documento con te.', 'La documentazione è online.'],
  },
  prize: {
    en: ['Congratulations! You have won an iPhone.', 'Congratulations on your graduation.'],
    de: ['Herzlichen Glückwunsch, Sie haben gewonnen!', 'Herzlichen Glückwunsch zum Geburtstag.'],
    fr: ['Félicitations, vous avez gagné !', 'Félicitations pour votre mariage.'],
    es: ['¡Felicidades, has ganado un premio!', 'Felicidades por tu cumpleaños.'],
    pt: ['Parabéns, você ganhou um prêmio!', 'Parabéns pelo aniversário.'],
    it: ['Congratulazioni, hai vinto!', 'Congratulazioni per la laurea.'],
  },
  seed: {
    en: ['Enter your 12-word recovery phrase.', 'Enter your phone number.'],
    de: ['Geben Sie Ihre Wiederherstellungsphrase ein.', 'Geben Sie Ihre Telefonnummer ein.'],
    fr: ['Saisissez votre phrase de récupération.', 'Saisissez votre numéro.'],
    es: ['Introduzca su frase semilla.', 'Introduzca su número.'],
    pt: ['Digite sua frase de recuperação.', 'Digite seu número.'],
    it: ['Inserisci la tua frase di recupero.', 'Inserisci il tuo numero.'],
    ja: ['シードフレーズを入力してください。', '電話番号を入力してください。'],
  },
  'allow-notifications': {
    en: ['Click Allow to confirm that you are not a robot.', 'Click Save to keep your changes.'],
    de: ['Klicken Sie auf „Zulassen“, um fortzufahren.', 'Klicken Sie auf Speichern.'],
    fr: ['Cliquez sur « Autoriser » pour continuer.', 'Cliquez sur Enregistrer.'],
    es: ['Haga clic en Permitir para continuar.', 'Haga clic en Guardar.'],
    pt: ['Clique em Permitir para continuar.', 'Clique em Salvar.'],
    it: ['Fai clic su Consenti per continuare.', 'Fai clic su Salva.'],
  },
  'invest-returns': {
    en: ['Guaranteed returns on every deposit.', 'Past returns are no guarantee of future results.'],
    de: ['Garantierte Rendite für alle Anleger.', 'Die Rendite schwankt.'],
    fr: ['Rendement garanti chaque mois.', 'Le rendement varie.'],
    es: ['Rentabilidad garantizada cada mes.', 'La rentabilidad varía.'],
    pt: ['Retorno garantido todo mês.', 'O retorno varia.'],
    it: ['Rendimenti garantiti ogni mese.', 'I rendimenti variano.'],
  },
  'shop-discount': {
    en: ['Everything 90% off today only!', 'Everything 10% off today.'],
    de: ['Alles mit 80% Rabatt!', 'Alles mit 10% Rabatt.'],
    fr: ['Tout à -80% aujourd’hui !', 'Tout à -10% aujourd’hui.'],
    es: ['Todo con 80% de descuento.', 'Todo con 10% de descuento.'],
    pt: ['Tudo com 80% de desconto.', 'Tudo com 10% de desconto.'],
    it: ['Tutto all’80% di sconto.', 'Tutto al 10% di sconto.'],
  },
  claim: {
    en: ['Connect your wallet to claim your rewards.', 'Connect your printer to the network.'],
    de: ['Jetzt Airdrop abholen!', 'Jetzt Newsletter abonnieren.'],
    fr: ['Réclamez votre airdrop maintenant.', 'Réclamez votre colis au bureau.'],
    es: ['Reclame su airdrop ahora.', 'Reclame su paquete en la oficina.'],
    pt: ['Resgate seu airdrop agora.', 'Resgate seu pacote na agência.'],
  },
};

describe('multilingual lexicon', () => {
  for (const [key, langs] of Object.entries(LEXICON) as [LexKey, Partial<Record<Lang, RegExp>>][]) {
    for (const [lang, re] of Object.entries(langs) as [Lang, RegExp][]) {
      it(`${key} (${lang}): one lure sentence matches, one ordinary sentence does not`, () => {
        const pair = SAMPLES[key][lang];
        assert.ok(pair, `samples missing for ${key}/${lang}`);
        assert.ok(re.test(pair![0]), `lure: ${pair![0]}`);
        assert.ok(!re.test(pair![1]), `ordinary: ${pair![1]}`);
      });
    }
  }

  it('every language is scanned whatever the page says its lang is, and the hit names its language', () => {
    const h = lexicon('Ihr Konto wurde gesperrt. Bitte bestätigen Sie Ihre Identität innerhalb von 24 Stunden.');
    assert.deepEqual([h.suspended?.lang, h.verify?.lang, h.urgency?.lang], ['de', 'de', 'de']);
  });

  it('a German account-threat page next to a password form gets the account-lure finding, labelled German', () => {
    const c = capture({ lang: 'en', title: 'Anmelden', text: 'Ihr Konto wurde vorübergehend gesperrt. Bestätigen Sie Ihre Identität.', forms: [form()] });
    const s = analyzePage(c, []).signals.find((x) => x.id === 'sandbox-account-lure');
    assert.equal(s?.severity, 'medium');
    assert.ok(s?.evidence?.some((e) => /\(German\)/.test(e)), JSON.stringify(s?.evidence));
  });
});
