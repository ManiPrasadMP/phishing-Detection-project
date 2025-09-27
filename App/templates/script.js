$(document).ready(function () {
    // Handle form submission with AJAX
    $('#url-form').on('submit', function (event) {
        event.preventDefault();  // Prevent default form submission
    
    
        var urlInput = $('#url-input').val();  // Get the URL entered by the user

        // Send AJAX request to the Django backend
        $.ajax({
            url: '/phish.html/',  // URL to the Django view
            type: 'GET',  // Use GET method
            data: {
                'url': urlInput  // Pass the URL input as data
            },
            success: function (response) {
                // Display the result
                $('#result-text').text(response.result);
            },
            error: function (xhr, status, error) {
                // Handle errors
                $('#result-text').text('Error: ' + error);
            }
        });
    });
});