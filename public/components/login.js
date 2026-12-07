document.addEventListener('DOMContentLoaded', function() {
    const loginForm = document.getElementById('login-form');
    const alertSuccess = document.getElementById('alert-success');
    const alertDanger = document.getElementById('alert-danger');
    const btnSubmit = loginForm.querySelector('button[type="submit"]'); // Capturamos el botón

    let estaBloqueado = false; 
    function iniciarTemporizadorBloqueo(segundos) {
        estaBloqueado = true;
        btnSubmit.disabled = true;
        
        const textoOriginal = btnSubmit.textContent;
        let tiempoRestante = parseInt(segundos);

        alertDanger.style.display = 'block';
        alertDanger.style.color = 'red';

        alertDanger.textContent = `Demasiados intentos. Por favor, espera ${tiempoRestante} segundos.`;
        btnSubmit.textContent = `Bloqueado (${tiempoRestante}s)`;

        const intervalo = setInterval(() => {
            tiempoRestante--;
            
            if (tiempoRestante > 0) {
                alertDanger.textContent = `Demasiados intentos. Por favor, espera ${tiempoRestante} segundos.`;
                btnSubmit.textContent = `Bloqueado (${tiempoRestante}s)`;
            } else {
                clearInterval(intervalo);
                estaBloqueado = false;
                btnSubmit.disabled = false;
                btnSubmit.textContent = textoOriginal;
                alertDanger.textContent = '';
                alertDanger.style.display = 'none';
            }
        }, 1000);
    }

    loginForm.addEventListener('submit', function(e) {
        e.preventDefault();
        
        if (estaBloqueado) return;

        alertSuccess.style.display = 'none';
        alertDanger.style.display = 'none';
        
        const formData = new FormData(loginForm);
        
        fetch('../../controller/c_usuarios.php?action=login', {
            method: 'POST',
            body: formData
        })
        .then(response => {
            if (response.status === 429 || response.status === 423) {
                const headerRetry = response.headers.get('Retry-After');
                
                return response.json().then(data => {
                    let segundosEspera = 60; 
                    if (data && data.retry_after) {
                        segundosEspera = data.retry_after;
                    } else if (headerRetry) {
                        segundosEspera = headerRetry;
                    }
                    
                    iniciarTemporizadorBloqueo(segundosEspera);
                    
                    throw new Error('BLOQUEADO');
                });
            }
            return response.json();
        })
        .then(data => {
            if (data.success) {
                alertSuccess.textContent = data.success;
                alertSuccess.style.display = 'block';
                
                setTimeout(function() {
                    window.location.href = data.redirect || '../../index.html';
                }, 1000);
            } else if (data.error) {
                // Mostrar mensaje de error
                alertDanger.textContent = data.error;
                alertDanger.style.display = 'block';
            }
        })
        .catch(error => {
            if (error.message === 'BLOQUEADO') {
                return;
            }
            
            console.error('Error:', error);
            alertDanger.textContent = 'Error al procesar la solicitud. Inténtelo de nuevo.';
            alertDanger.style.display = 'block';
        });
    });
});