$(document).ready(function () {
    // Handle form submission with AJAX
    $('#text-form').on('submit', function (event) {
        event.preventDefault();  // Prevent default form submission

        var textInput = $('#text-input').val();  // Get the URL entered by the user

        // Send AJAX request to the Django backend
        $.ajax({
            url: '/home.html/',  // URL to the Django view
            type: 'GET',  // Use GET method
            data: {
                'text': textInput  // Pass the text input as data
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