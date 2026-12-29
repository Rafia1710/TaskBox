/* ==========================================================================
   Trust Box - Client-side helpers (Stage 3)
   - Voice-to-text input in English, Telugu, and Hindi (Web Speech API)
   - Dynamic submission form controls (HOD / Principal / Committee / Harassment)
   ========================================================================== */

document.addEventListener("DOMContentLoaded", function () {
    // 1. Toggle receiver dropdowns and ICC sexual harassment lock
    const receiverType = document.getElementById("receiver_type");
    const hodGroup = document.getElementById("hod_group");
    const committeeGroup = document.getElementById("committee_group");
    const harassmentBox = document.getElementById("is_harassment");
    const harassmentNotice = document.getElementById("harassment_notice");
    const receiverSection = document.getElementById("receiver_section");

    function updateReceiverUI() {
        if (harassmentBox && harassmentBox.checked) {
            if (harassmentNotice) harassmentNotice.style.display = "block";
            if (receiverSection) receiverSection.style.opacity = "0.55";
            if (receiverType) receiverType.disabled = true;
            if (hodGroup) hodGroup.style.display = "none";
            if (committeeGroup) committeeGroup.style.display = "none";
            return;
        }
        if (harassmentNotice) harassmentNotice.style.display = "none";
        if (receiverSection) receiverSection.style.opacity = "1";
        if (receiverType) receiverType.disabled = false;

        const val = receiverType ? receiverType.value : "";
        if (hodGroup) hodGroup.style.display = val === "hod" ? "block" : "none";
        if (committeeGroup) committeeGroup.style.display = val === "committee" ? "block" : "none";
    }

    if (receiverType) receiverType.addEventListener("change", updateReceiverUI);
    if (harassmentBox) harassmentBox.addEventListener("change", updateReceiverUI);
    updateReceiverUI();

    // 2. Voice-to-text (English, Telugu, Hindi) using browser Speech Recognition
    const micBtn = document.getElementById("voice_btn");
    const voiceStatus = document.getElementById("voice_status");
    const langSelect = document.getElementById("language");
    const bodyTextarea = document.getElementById("body");

    if (micBtn && bodyTextarea) {
        const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (!SpeechRecognition) {
            micBtn.disabled = true;
            if (voiceStatus) {
                voiceStatus.textContent = "Voice typing is not supported in this browser (try Chrome or Edge). You can type normally.";
            }
        } else {
            let recognition = null;
            let isListening = false;

            const langMap = {
                en: "en-IN",
                te: "te-IN",
                hi: "hi-IN"
            };

            micBtn.addEventListener("click", function () {
                if (isListening && recognition) {
                    recognition.stop();
                    return;
                }

                recognition = new SpeechRecognition();
                recognition.lang = langMap[langSelect ? langSelect.value : "en"] || "en-IN";
                recognition.continuous = true;
                recognition.interimResults = false;

                recognition.onstart = function () {
                    isListening = true;
                    micBtn.textContent = "Stop Speaking";
                    micBtn.classList.remove("btn-secondary");
                    micBtn.classList.add("btn-danger");
                    if (voiceStatus) {
                        voiceStatus.textContent = "Listening... Speak clearly. You can edit the text after stopping.";
                    }
                };

                recognition.onresult = function (event) {
                    let transcript = "";
                    for (let i = event.resultIndex; i < event.results.length; i++) {
                        if (event.results[i].isFinal) {
                            transcript += event.results[i][0].transcript + " ";
                        }
                    }
                    if (transcript) {
                        const prefix = bodyTextarea.value && !bodyTextarea.value.endsWith(" ") ? " " : "";
                        bodyTextarea.value += prefix + transcript;
                    }
                };

                recognition.onerror = function (event) {
                    if (voiceStatus) {
                        voiceStatus.textContent = "Microphone error (" + event.error + "). You can still type your message.";
                    }
                };

                recognition.onend = function () {
                    isListening = false;
                    micBtn.textContent = "Speak Message";
                    micBtn.classList.remove("btn-danger");
                    micBtn.classList.add("btn-secondary");
                    if (voiceStatus) {
                        voiceStatus.textContent = "Stopped. Please review or edit your text before submitting.";
                    }
                };

                recognition.start();
            });
        }
    }
});
